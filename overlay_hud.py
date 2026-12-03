"""HUD panels, tabs, widgets, callbacks, and Windows tray icon."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import math
import os
from pathlib import Path
import re
import sys
import threading
from threading import Event, Thread
import time
import tkinter as tk
from tkinter import messagebox
from concurrent.futures import Future

from rathena_terrain import MAP_PORTALS, find_map_route, matches_city, search_mob_catalog
from overlay_gdi import (
    LRESULT,
    SURVIVAL_NUMBERS,
    _resolve_resource,
    get_app_dir,
    kernel32,
    log_overlay_exception,
    npc_colors,
    u32,
)
from overlay_nav import (
    HUD_BINDINGS,
    HUD_KEY_NAMES,
    SKILL_HOTKEYS,
    SKILL_MODES,
    WORLD_MAP_REGION_LABELS,
    _kafra_destination_index,
    _normalize_menu_text,
    get_kafra_network_map_entry,
    load_filters_config,
    load_kafra_network,
    load_skills_config,
    load_world_map_regions,
    normalize_skill_slot,
    parse_navi_command,
    save_filters_config,
    save_skills_config,
)

_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

_WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", _WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HICON),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wintypes.HICON),
    ]


u32.RegisterClassW.argtypes = (ctypes.c_void_p,)
u32.RegisterClassW.restype = wintypes.ATOM
u32.RegisterClassExW.argtypes = (ctypes.POINTER(_WNDCLASSEXW),)
u32.RegisterClassExW.restype = wintypes.ATOM
u32.UnregisterClassW.argtypes = (wintypes.LPCWSTR, wintypes.HINSTANCE)
u32.UnregisterClassW.restype = wintypes.BOOL
u32.CreateWindowExW.argtypes = (
    wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
)
u32.CreateWindowExW.restype = wintypes.HWND
u32.DestroyWindow.argtypes = (wintypes.HWND,)
u32.DestroyWindow.restype = wintypes.BOOL
u32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
u32.DefWindowProcW.restype = LRESULT
u32.GetMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT)
u32.GetMessageW.restype = wintypes.BOOL
u32.TranslateMessage.argtypes = (ctypes.POINTER(wintypes.MSG),)
u32.TranslateMessage.restype = wintypes.BOOL
u32.DispatchMessageW.argtypes = (ctypes.POINTER(wintypes.MSG),)
u32.DispatchMessageW.restype = LRESULT
u32.PostQuitMessage.argtypes = (ctypes.c_int,)
u32.PostQuitMessage.restype = None
u32.CreatePopupMenu.argtypes = ()
u32.CreatePopupMenu.restype = wintypes.HMENU
u32.AppendMenuW.argtypes = (wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR)
u32.AppendMenuW.restype = wintypes.BOOL
u32.TrackPopupMenu.argtypes = (
    wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
)
u32.TrackPopupMenu.restype = wintypes.BOOL
u32.DestroyMenu.argtypes = (wintypes.HMENU,)
u32.DestroyMenu.restype = wintypes.BOOL
u32.LoadIconW.argtypes = (wintypes.HINSTANCE, ctypes.c_void_p)
u32.LoadIconW.restype = wintypes.HICON
u32.DestroyIcon.argtypes = (wintypes.HICON,)
u32.DestroyIcon.restype = wintypes.BOOL
u32.RegisterWindowMessageW.argtypes = (wintypes.LPCWSTR,)
u32.RegisterWindowMessageW.restype = wintypes.UINT
u32.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
u32.GetCursorPos.restype = wintypes.BOOL
u32.SetForegroundWindow.argtypes = (wintypes.HWND,)
u32.SetForegroundWindow.restype = wintypes.BOOL
u32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
u32.PostMessageW.restype = wintypes.BOOL
u32.IsWindow.argtypes = (wintypes.HWND,)
u32.IsWindow.restype = wintypes.BOOL
_shell32.Shell_NotifyIconW.argtypes = (wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW))
_shell32.Shell_NotifyIconW.restype = wintypes.BOOL
_shell32.ExtractIconExW.argtypes = (
    wintypes.LPCWSTR, ctypes.c_int,
    ctypes.POINTER(wintypes.HICON), ctypes.POINTER(wintypes.HICON), wintypes.UINT,
)
_shell32.ExtractIconExW.restype = wintypes.UINT


class WindowsTrayIcon:
    """Ícone nativo na Área de Notificação do Windows com menu popup (sem dependências externas)."""

    WM_NULL = 0x0000
    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_APP = 0x8000
    WM_TRAYICON = WM_APP + 1
    WM_LBUTTONUP = 0x0202
    WM_RBUTTONUP = 0x0205

    NIM_ADD = 0x00000000
    NIM_DELETE = 0x00000002
    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004

    MF_STRING = 0x00000000
    MF_SEPARATOR = 0x00000800
    TPM_LEFTALIGN = 0x0000
    TPM_BOTTOMALIGN = 0x0020
    TPM_NONOTIFY = 0x0080
    TPM_RETURNCMD = 0x0100

    IDI_APPLICATION = 32512

    ID_TOGGLE_OVERLAY = 1001
    ID_TOGGLE_AUTOMATION = 1002
    ID_EXIT = 1003

    def __init__(self, tooltip: str = "Ragnalok Overlay", on_exit=None):
        self.tooltip = str(tooltip)[:127]
        self._on_exit_fallback = on_exit
        self._overlay = None
        self._root = None
        self._stop_event = None
        self._hwnd = None
        self._hicon = None
        self._owns_icon = False
        self._hinst = None
        self._class_name = f"RagnalokTrayWnd_{os.getpid()}_{id(self)}"
        self._wm_taskbar_created = u32.RegisterWindowMessageW("TaskbarCreated")
        self._wndproc_ref = _WNDPROC(self._wndproc)
        self._thread = None
        self._started = Event()
        self._stopped = False
        self._nid = None

    def attach_overlay(self, overlay, root, stop_event: Event | None = None):
        """Vincula a instância ativa do Overlay e a janela raiz Tkinter ao ícone da bandeja."""
        self._overlay = overlay
        self._root = root
        self._stop_event = stop_event

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stopped = False
        self._started.clear()
        self._thread = Thread(target=self._run_loop, name="RagnalokTrayThread", daemon=True)
        self._thread.start()
        self._started.wait(timeout=2.0)

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        hwnd = self._hwnd
        if hwnd:
            try:
                self._remove_icon()
            except Exception:
                pass
            try:
                if u32.IsWindow(hwnd):
                    u32.PostMessageW(hwnd, self.WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)

    def _load_icon(self):
        # Tenta extrair o ícone pequeno do próprio executável (ex.: Ragnalok.exe)
        if getattr(sys, "frozen", False) and sys.executable:
            small_icon = wintypes.HICON(0)
            count = _shell32.ExtractIconExW(sys.executable, 0, None, ctypes.byref(small_icon), 1)
            if count > 0 and small_icon.value:
                self._owns_icon = True
                return small_icon
        # Fallback: ícone padrão de aplicação do Windows
        self._owns_icon = False
        return u32.LoadIconW(None, ctypes.c_void_p(self.IDI_APPLICATION))

    def _add_icon(self):
        if not self._hwnd:
            return
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = self.NIF_MESSAGE | self.NIF_ICON | self.NIF_TIP
        nid.uCallbackMessage = self.WM_TRAYICON
        nid.hIcon = self._hicon
        nid.szTip = self.tooltip
        self._nid = nid
        _shell32.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(nid))

    def _remove_icon(self):
        if self._nid is not None:
            _shell32.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(self._nid))
            self._nid = None

    def _show_popup_menu(self):
        if not self._hwnd:
            return
        hmenu = u32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            ov = self._overlay
            if ov is not None:
                ov_visible = bool(getattr(ov, "_overlay_visible", True) and getattr(ov, "_hud_panel_visible", True))
                auto_running = bool(getattr(ov, "_automation_running", False))
                lbl_overlay = "Ocultar Overlay" if ov_visible else "Mostrar Overlay"
                lbl_auto = "Pausar Automação" if auto_running else "Retomar Automação"
            else:
                lbl_overlay = "Mostrar / Ocultar Overlay"
                lbl_auto = "Pausar / Retomar Automação"

            u32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TOGGLE_OVERLAY, lbl_overlay)
            u32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TOGGLE_AUTOMATION, lbl_auto)
            u32.AppendMenuW(hmenu, self.MF_SEPARATOR, 0, None)
            u32.AppendMenuW(hmenu, self.MF_STRING, self.ID_EXIT, "Fechar Ragnalok")

            pt = wintypes.POINT()
            u32.GetCursorPos(ctypes.byref(pt))
            u32.SetForegroundWindow(self._hwnd)
            cmd = u32.TrackPopupMenu(
                hmenu,
                self.TPM_LEFTALIGN | self.TPM_BOTTOMALIGN | self.TPM_RETURNCMD | self.TPM_NONOTIFY,
                pt.x,
                pt.y,
                0,
                self._hwnd,
                None,
            )
            u32.PostMessageW(self._hwnd, self.WM_NULL, 0, 0)
            if cmd:
                self._dispatch_command(int(cmd))
        finally:
            u32.DestroyMenu(hmenu)

    def _dispatch_command(self, cmd: int):
        ov = self._overlay
        root = self._root
        if cmd == self.ID_TOGGLE_OVERLAY:
            if ov is not None and root is not None:
                try:
                    root.after(0, ov._toggle_overlay_from_tray)
                except Exception:
                    pass
        elif cmd == self.ID_TOGGLE_AUTOMATION:
            if ov is not None and root is not None:
                try:
                    root.after(0, ov._toggle_automation_from_tray)
                except Exception:
                    pass
        elif cmd == self.ID_EXIT:
            self._remove_icon()
            if self._stop_event is not None:
                self._stop_event.set()
            if ov is not None and root is not None:
                try:
                    root.after(0, lambda: ov._request_exit_from_tray(self._stop_event))
                except Exception:
                    os._exit(0)
            elif self._on_exit_fallback is not None:
                try:
                    self._on_exit_fallback()
                except Exception:
                    os._exit(0)
            else:
                os._exit(0)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if not hwnd:
            return 0
        try:
            if msg == self.WM_TRAYICON:
                ev = lparam & 0xFFFF
                if ev in (self.WM_RBUTTONUP, self.WM_LBUTTONUP):
                    self._show_popup_menu()
                    return 0
            elif self._wm_taskbar_created and msg == self._wm_taskbar_created:
                self._add_icon()
                return 0
            elif msg == self.WM_CLOSE:
                self._remove_icon()
                if u32.IsWindow(hwnd):
                    u32.DestroyWindow(hwnd)
                return 0
            elif msg == self.WM_DESTROY:
                self._remove_icon()
                u32.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return int(u32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _run_loop(self):
        try:
            self._hinst = kernel32.GetModuleHandleW(None)
            if not self._hinst:
                self._started.set()
                return
            self._hicon = self._load_icon()

            wc = _WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = self._hinst
            wc.hIcon = self._hicon
            wc.hIconSm = self._hicon
            wc.lpszClassName = self._class_name
            self._wc = wc

            if not u32.RegisterClassExW(ctypes.byref(wc)):
                self._started.set()
                return
            self._hwnd = u32.CreateWindowExW(
                0,
                self._class_name,
                self.tooltip,
                0,
                0, 0, 0, 0,
                None,
                None,
                self._hinst,
                None,
            )
            if self._hwnd and u32.IsWindow(self._hwnd):
                self._add_icon()
            self._started.set()

            if not self._hwnd or not u32.IsWindow(self._hwnd):
                return

            msg = wintypes.MSG()
            while not self._stopped:
                ret = u32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if ret <= 0:
                    break
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:
            print(f"[Tray] Aviso ao iniciar ícone na bandeja: {exc}", flush=True)
            self._started.set()
        finally:
            try:
                self._remove_icon()
            except Exception:
                pass
            if self._owns_icon and self._hicon:
                try:
                    u32.DestroyIcon(self._hicon)
                except Exception:
                    pass
                self._hicon = None
            if self._hinst:
                try:
                    u32.UnregisterClassW(self._class_name, self._hinst)
                except Exception:
                    pass
            self._hwnd = None



class OverlayHudMixin:
    """Mixin com construção da HUD, callbacks de botões e sincronização de controles."""

    @staticmethod
    def _guard_hud_callback(callback):
        def guarded(*args):
            try:
                return callback(*args)
            except (tk.TclError, ValueError):
                return None
            except Exception:
                log_overlay_exception("HUD")
                return None

        return guarded

    def _create_hud_panel(self):
        guard = self._guard_hud_callback
        bg, surface, fg = "#12141d", "#222638", "#eef0f8"
        blue, purple = "#3b82f6", "#8b5cf6"
        font = ("Segoe UI", 9)
        button_style = dict(bg=surface, fg=fg, activebackground=blue,
                            activeforeground="#ffffff", relief="flat", bd=0,
                            font=font, padx=5, pady=2, cursor="hand2")

        def window(title):
            hud = tk.Toplevel(self.root, bg=bg)
            hud.withdraw()
            hud.title(title)
            hud.overrideredirect(True)
            hud.resizable(False, False)
            hud.attributes("-alpha", 0.92, "-topmost", True, "-toolwindow", True)
            hud.bind("<Button-1>", guard(self._on_hud_control_click), add="+")
            hud.bind("<ButtonRelease-1>", guard(self._on_hud_control_release), add="+")
            return hud

        def row(parent):
            frame = tk.Frame(parent, bg=bg)
            frame.pack(fill="x", pady=2)
            return frame

        def label(parent, text, color=fg):
            return tk.Label(parent, text=text, bg=bg, fg=color, font=font, anchor="w")

        def button(parent, text, command, side="left"):
            def wrapped_cmd(*args):
                self._mark_hud_control_click()
                now = time.monotonic()
                self._hud_click_grace = (now, now + 0.8)
                self._hud_manual_clicks.clear()
                self._focus_hud_game()
                return command(*args)
            widget = tk.Button(parent, text=text, command=guard(wrapped_cmd), **button_style)
            widget.pack(side=side, padx=1)
            return widget

        def entry(parent, width=None):
            options = {"width": width} if width else {}
            widget = tk.Entry(parent, bg=surface, fg=fg, insertbackground=fg,
                              relief="flat", bd=3, font=font, **options)
            widget.pack(side="left", fill="x", expand=width is None, padx=2)
            self._bind_hud_entry(widget, surface)
            return widget

        def menu(parent, var, values, command=None):
            caption = tk.StringVar()
            def update_caption(*_):
                caption.set(f"{var.get()} ▾")
            update_caption = guard(update_caption)
            var.trace_add("write", update_caption)
            update_caption()

            def open_choices():
                already_open = self._hud_choice_button is widget
                self._dismiss_hud_choice()
                if already_open:
                    return
                choices = tk.Toplevel(self.root, bg=surface)
                choices.withdraw()
                choices.overrideredirect(True)
                choices.resizable(False, False)
                choices.attributes("-alpha", 0.96, "-topmost", True, "-toolwindow", True)
                choices.configure(highlightthickness=1, highlightbackground=purple)
                choices.bind("<Button-1>", guard(self._on_hud_control_click), add="+")
                listing = listbox(choices, min(7, len(values)), expand=True)
                listing.insert(tk.END, *values)
                if var.get() in values:
                    listing.see(values.index(var.get()))

                def choose(event):
                    value = values[listing.nearest(event.y)]
                    self._dismiss_hud_choice()
                    var.set(value)
                    if command:
                        command(value)
                    return "break"

                listing.bind("<Button-1>", lambda _event: "break")
                listing.bind("<ButtonRelease-1>", guard(choose))
                choices.update_idletasks()
                cw = max(160, widget.winfo_width() + 24)
                ch = max(40, choices.winfo_reqheight())
                cx, cy = self._clamp_hud_pos(
                    widget.winfo_rootx(),
                    widget.winfo_rooty() + widget.winfo_height(),
                    cw,
                    ch,
                )
                choices.geometry(f"{cw}x{ch}+{cx}+{cy}")
                choices.deiconify()
                choices.lift()
                self._hud_choice = choices
                self._hud_choice_button = widget

            widget = tk.Button(parent, textvariable=caption, command=guard(open_choices),
                               takefocus=False, **button_style)
            widget.pack(side="left", padx=2)

        def listbox(parent, height, expand=False):
            frame = tk.Frame(parent, bg=bg)
            frame.pack(fill="both", expand=expand, pady=2)
            scroll = tk.Scrollbar(frame)
            widget = tk.Listbox(frame, height=height, width=1, bg=surface, fg=fg,
                                selectbackground=blue, exportselection=False, relief="flat",
                                highlightthickness=0, font=font, takefocus=False, yscrollcommand=scroll.set)
            def select(event):
                self._on_hud_control_click(event)
                if widget.size():
                    index = widget.nearest(event.y)
                    widget.selection_clear(0, tk.END)
                    widget.selection_set(index)
                    widget.activate(index)
                return "break"

            widget.bind("<Button-1>", guard(select))
            widget.pack(side="left", fill="both", expand=True)
            scroll.configure(command=widget.yview)
            scroll.pack(side="right", fill="y")
            return widget

        def selection(widget):
            indices = widget.curselection()
            if indices:
                return getattr(widget, "_hud_rows", ())[indices[0]]

        def split(parent):
            frame = row(parent)
            frame.columnconfigure((0, 1), weight=1, uniform="filters")
            columns = [tk.Frame(frame, bg=bg) for _ in range(2)]
            for idx, column in enumerate(columns):
                column.grid(row=0, column=idx, sticky="nsew", padx=2)
            return columns

        try:
            from grf_catalog_ui import GrfCatalogIndex, VisualCatalogPanel, VisualIconList, set_item_tier_in_store
            if getattr(self, "_grf_catalog_index", None) is None:
                self._grf_catalog_index = GrfCatalogIndex(
                    fallback_item_names=self.names.get("drop", {}),
                    fallback_mob_names=self.names.get("mob", {}),
                )
        except Exception:
            VisualCatalogPanel = None
            VisualIconList = None
            set_item_tier_in_store = None
            if not hasattr(self, "_grf_catalog_index"):
                self._grf_catalog_index = None

        filter_views = []

        def filter_list(parent, title, ids, names, catalog, kind="item"):
            label(parent, title, purple).pack(fill="x")
            def remove_key(value):
                if isinstance(value, int):
                    ids.discard(value)
                else:
                    names.discard(value)
                update_filters()
            if VisualIconList is not None:
                widget = VisualIconList(
                    parent, self._grf_catalog_index, kind=kind, height=76,
                    actions=[("✕", remove_key)], bg=bg, surface=surface, fg=fg, select_bg=blue,
                )
                widget.pack(fill="both", expand=True, pady=2)
            else:
                widget = listbox(parent, 3)
            controls = row(parent)
            field = entry(controls)

            def add(*_):
                value = field.get().strip()
                numeric = value.lstrip("#")
                if numeric.isdecimal():
                    ids.add(int(numeric))
                elif value:
                    names.add(value.lower())
                field.delete(0, tk.END)
                update_filters()

            def remove():
                if VisualIconList is not None and isinstance(widget, VisualIconList):
                    return
                selected = selection(widget)
                if selected:
                    remove_key(selected[0])

            field._hud_submit = add
            button(controls, "+", add)
            if VisualIconList is None:
                button(controls, "Remover", remove)
            filter_views.append((widget, ids, names, catalog))

        def update_filters():
            for widget, ids, names, catalog in filter_views:
                rows = [(key, f"{catalog.get(key, 'ID')} (#{key})", key if isinstance(key, int) else None) for key in ids]
                rows.extend((name, name, None) for name in names)
                sorted_rows = sorted(rows, key=lambda item: item[1].casefold())
                if VisualIconList is not None and isinstance(widget, VisualIconList):
                    widget.set_rows(sorted_rows)
                else:
                    self._set_hud_list(widget, [(r[0], r[1]) for r in sorted_rows])
            self.filters_config["mob_filter_mode"] = self._mob_filter_mode
            self.filters_config["mob_whitelist"] = sorted(int(x) for x in self.mob_whitelist if isinstance(x, int) or str(x).isdigit())
            self.filters_config["mob_blacklist"] = sorted(int(x) for x in self.mob_blacklist if isinstance(x, int) or str(x).isdigit())
            self.filters_config["drop_filter_mode"] = self._drop_filter_mode
            self.filters_config["drop_whitelist"] = sorted(int(x) for x in self.drop_whitelist if isinstance(x, int) or str(x).isdigit())
            self.filters_config["drop_blacklist"] = sorted(int(x) for x in self.drop_blacklist if isinstance(x, int) or str(x).isdigit())
            self.filters_config["tier1_items"] = list(self.tier1_items)
            self.filters_config["tier3_items"] = list(self.tier3_items)
            save_filters_config(self.filters_config)
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None:
                ctrl.set_options(
                    mob_filter_mode=self._mob_filter_mode,
                    mob_whitelist=self.mob_whitelist,
                    mob_blacklist=self.mob_blacklist,
                    drop_filter_mode=self._drop_filter_mode,
                    drop_whitelist=self.drop_whitelist,
                    drop_blacklist=self.drop_blacklist,
                    keep_tier1_in_bag=bool(self.filters_config.get("keep_tier1_in_bag", True)),
                    kafra_deposit_rule=str(self.filters_config.get("kafra_deposit_rule", "all")),
                    kafra_deposit_items=self.filters_config.get("kafra_deposit_items", ()),
                    kafra_protected_items=self.filters_config.get("kafra_protected_items", [601, 602]),
                    anti_ks_enabled=bool(self.filters_config.get("anti_ks_enabled", False)),
                    flee_mvp_enabled=bool(self.filters_config.get("flee_mvp_enabled", False)),
                    flee_level_diff=int(self.filters_config.get("flee_level_diff", 10)),
                    flee_action=str(self.filters_config.get("flee_action", "fly_wing")),
                    sit_rest_enabled=bool(self.filters_config.get("sit_rest_enabled", True)),
                    auto_skills_enabled=bool(self.filters_config.get("auto_skills_enabled", True)),
                    patrol_ab_enabled=bool(self.filters_config.get("patrol_ab_enabled", False)),
                    nav_mode=str(self.filters_config.get("nav_mode", "EXPLORE_MAP")),
                    patrol_ab_points=(
                        (tuple(self.filters_config["patrol_ab_point_a"]), tuple(self.filters_config["patrol_ab_point_b"]))
                        if self.filters_config.get("patrol_ab_point_a") and self.filters_config.get("patrol_ab_point_b")
                        else None
                    ),
                    patrol_ab_loot=bool(self.filters_config.get("patrol_ab_loot", True)),
                    patrol_ab_farm=bool(self.filters_config.get("patrol_ab_farm", True)),
                )

        def quick_filters(parent, widget, whitelist, blacklist, on_add=None):
            def add(mode, ids):
                selected = selection(widget)
                if selected:
                    key = selected[0]
                    if isinstance(key, int) and key:
                        ids.add(key)
                    elif isinstance(key, str):
                        with self._session_items_lock:
                            ids.update(self._session_item_ids[key])
                    if on_add:
                        on_add(mode)
                    update_filters()

            button(parent, "+ Whitelist", lambda: add("Whitelist", whitelist))
            button(parent, "+ Blacklist", lambda: add("Blacklist", blacklist))

        dock = self._hud_panel = window("Ragnalok Top Dock")
        drawer = self._hud_drawer = window("Ragnalok Gavetas")
        drawer.geometry("430x370")
        drawer_header = tk.Frame(drawer, bg="#181b28", padx=8, pady=3, cursor="fleur")
        drawer_header.pack(fill="x")
        drawer_grip = tk.Label(drawer_header, text="⠿ Painel (arrastar)", bg="#181b28", fg=purple,
                               font=("Segoe UI", 8, "bold"), cursor="fleur")
        drawer_grip.pack(side="left")
        drawer_close = tk.Label(drawer_header, text="✕", bg="#181b28", fg="#94a3b8",
                                font=("Segoe UI", 9, "bold"), cursor="hand2", padx=4)
        drawer_close.pack(side="right")
        drawer_close.bind("<Button-1>", guard(lambda _e: self._close_hud_drawer()))
        drawer_body = tk.Frame(drawer, bg=bg)
        drawer_body.pack(fill="both", expand=True)
        self._hud_drawer_body = drawer_body

        submenu = self._hud_submenu = window("Ragnalok Submenu")
        submenu.configure(highlightthickness=1, highlightbackground=purple)
        submenu_header = tk.Frame(submenu, bg="#181b28", padx=6, pady=2, cursor="fleur")
        submenu_header.pack(fill="x")
        submenu_grip = tk.Label(submenu_header, text="⠿ Submenu", bg="#181b28", fg=purple,
                                font=("Segoe UI", 8, "bold"), cursor="fleur")
        submenu_grip.pack(side="left")
        submenu_close = tk.Label(submenu_header, text="✕", bg="#181b28", fg="#94a3b8",
                                 font=("Segoe UI", 8, "bold"), cursor="hand2", padx=2)
        submenu_close.pack(side="right")
        submenu_close.bind("<Button-1>", guard(lambda _e: self._close_hud_submenu()))
        self._hud_submenu_body = tk.Frame(submenu, bg=bg, padx=4, pady=4)
        self._hud_submenu_body.pack(fill="both", expand=True)

        strip = tk.Frame(dock, bg=bg, padx=4)
        strip.pack(fill="both", expand=True)
        drag_handle = tk.Label(strip, text="⠿", bg=bg, fg=purple, font=("Segoe UI", 10, "bold"),
                               cursor="fleur", padx=4)
        drag_handle.pack(side="left")
        self._hud_status = tk.StringVar(value="Mapa —  |  Peso —  |  Slots: —/100  |  00:00:00")
        status_label = tk.Label(strip, textvariable=self._hud_status, bg=bg, fg=blue, width=38,
                                font=("Segoe UI", 9, "bold"), anchor="w", cursor="fleur")
        status_label.pack(side="left")
        self._hud_farm_btn = button(strip, "⚔️ Farmar", self._on_hud_mode_farm)
        self._hud_kafra_btn = button(strip, "📦 Ir p/ Kafra", self._on_hud_mode_kafra)
        self._hud_pause_btn = button(strip, "⏹ Parar", self._on_hud_mode_pause)
        self._hud_bot_mode = "IDLE"
        self._hud_hide_game_btn = button(strip, "Ocultar Jogo", self._toggle_hide_game)
        self._set_hud_running(False)
        for target_kind, widgets in (
            ("panel", (strip, drag_handle, status_label)),
            ("drawer", (drawer_header, drawer_grip)),
            ("submenu", (submenu_header, submenu_grip)),
        ):
            for w in widgets:
                w.bind("<ButtonPress-1>", guard(lambda e, k=target_kind: self._begin_hud_drag(e, k)), add="+")
                w.bind("<B1-Motion>", guard(lambda e, k=target_kind: self._drag_hud(e, k)), add="+")
                w.bind("<ButtonRelease-1>", guard(lambda e, k=target_kind: self._end_hud_drag(e, k)), add="+")

        def help_icon(parent, tip_text):
            lbl = tk.Label(parent, text="?", bg=parent.cget("bg"), fg="#94a3b8",
                           font=("Segoe UI", 8, "bold"), cursor="question_arrow", padx=3)
            lbl.pack(side="right", padx=(2, 0))
            def show_tip(event):
                self._hide_hud_tooltip()
                tip = tk.Toplevel(self.root)
                tip.overrideredirect(True)
                tip.attributes("-topmost", True, "-toolwindow", True)
                tip.configure(bg="#0f172a", highlightthickness=1, highlightbackground=purple)
                tk.Label(tip, text=tip_text, bg="#0f172a", fg="#e2e8f0",
                         font=("Segoe UI", 8), justify="left", wraplength=240, padx=6, pady=4).pack()
                tip.geometry(f"+{event.x_root + 10}+{event.y_root + 12}")
                self._hud_tooltip_win = tip
            lbl.bind("<Enter>", guard(show_tip))
            lbl.bind("<Leave>", guard(lambda _e: self._hide_hud_tooltip()))
            lbl.bind("<Destroy>", guard(lambda _e: self._hide_hud_tooltip()))
            return lbl

        def add_submenu(title):
            frame = tk.Frame(self._hud_submenu_body, bg=bg, padx=4, pady=3)
            self._hud_submenu_frames[title] = frame
            self._hud_submenu_buttons[title] = button(strip, f"{title} ▾", lambda t=title: self._toggle_hud_submenu(t))
            return frame

        def sub_button(parent, text, command, tip=None):
            def wrapped():
                self._mark_hud_control_click()
                now = time.monotonic()
                self._hud_click_grace = (now, now + 0.8)
                self._hud_manual_clicks.clear()
                self._focus_hud_game()
                return command()
            if tip:
                r_f = row(parent)
                w = tk.Button(r_f, text=text, command=guard(wrapped), anchor="w", width=18, **button_style)
                w.pack(side="left", fill="x", expand=True)
                help_icon(r_f, tip)
                return w
            w = tk.Button(parent, text=text, command=guard(wrapped), anchor="w", width=20, **button_style)
            w.pack(fill="x", pady=1)
            return w

        def sub_check(parent, text, key, tip, on_change=None):
            var = tk.BooleanVar(value=bool(self.filters_config.get(key, False)))
            r_f = row(parent)
            def _toggle():
                self._save_hud_setting(key, var.get())
                if on_change:
                    on_change(var.get())
                self._sync_net_farm_controller()
            tk.Checkbutton(r_f, text=text, variable=var, command=guard(_toggle),
                           bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                           selectcolor=surface, font=font, bd=0, highlightthickness=0,
                           anchor="w", takefocus=False).pack(side="left", fill="x", expand=True)
            help_icon(r_f, tip)
            return var

        sub_farm = add_submenu("Farm")
        self._hud_btns["auto_farm"] = sub_button(sub_farm, "Farm (Combate)", self._toggle_auto_farm,
                                                 "Ativa ou pausa o ataque automático a monstros.")
        self._hud_btns["auto_loot"] = sub_button(sub_farm, "Loot (Coleta)", self._toggle_auto_loot,
                                                 "Ativa ou pausa a coleta automática de itens no chão.")
        sub_check(sub_farm, "Usar Habilidades Automáticas", "auto_skills_enabled",
                  "Dispara skills de buff e ataque configuradas via TCP (0x0438 / 0x0366).")
        sub_check(sub_farm, "Filtro Anti-KS", "anti_ks_enabled",
                  "Ignora monstros que já estão sendo atacados por outros jogadores.")
        sub_check(sub_farm, "Fugir de MVPs / Fortes", "flee_mvp_enabled",
                  "Foge automaticamente de MVPs, Mini-Bosses ou monstros muito acima do seu nível.")
        flee_cfg_row = row(sub_farm)
        label(flee_cfg_row, "+Nv:").pack(side="left")
        flee_lv_ent = entry(flee_cfg_row, 3)
        flee_lv_ent.insert(0, str(self.filters_config.get("flee_level_diff", 10)))
        def _save_flee_lv():
            try:
                val = max(1, min(99, int(flee_lv_ent.get().strip())))
            except ValueError:
                val = int(self.filters_config.get("flee_level_diff", 10))
            flee_lv_ent.delete(0, tk.END)
            flee_lv_ent.insert(0, str(val))
            self._save_hud_setting("flee_level_diff", val)
            self._sync_net_farm_controller()
        flee_lv_ent._hud_finish = _save_flee_lv
        flee_act_map = {"Asa de Mosca": "fly_wing", "Skill Teleporte": "teleport_skill", "Recuar": "retreat"}
        flee_act_rev = {v: k for k, v in flee_act_map.items()}
        flee_act_var = tk.StringVar(value=flee_act_rev.get(self.filters_config.get("flee_action", "fly_wing"), "Asa de Mosca"))
        menu(flee_cfg_row, flee_act_var, tuple(flee_act_map.keys()),
             lambda v: (self._save_hud_setting("flee_action", flee_act_map.get(v, "fly_wing")), self._sync_net_farm_controller()))
        help_icon(flee_cfg_row, "Diferença de nível (+Nv) e ação ao detectar MVP/monstro forte.")
        sub_check(sub_farm, "Sentar para recuperar HP/SP", "sit_rest_enabled",
                  "Senta automaticamente abaixo do HP%/SP% configurado e levanta ao recuperar ou sofrer dano.")

        sub_patrol = add_submenu("Patrulha A↔B")
        self._patrol_ab_status_var = tk.StringVar(value="Configure os pontos A e B ou use Espaço 2x.")
        def _start_ab_record():
            self._patrol_ab_recording = "A"
            self._patrol_space_last_ts = 0.0
            self._patrol_ab_status_var.set("Vá ao Ponto A no jogo e pressione Espaço 2x.")
            self._focus_hud_game()
        sub_button(sub_patrol, "Gravar Pontos A e B", _start_ab_record,
                   "Vá ao Ponto A no jogo e aperte Espaço 2x seguidas (~450ms), depois repita no Ponto B.")
        self._patrol_ax_var = tk.StringVar(value="")
        self._patrol_ay_var = tk.StringVar(value="")
        self._patrol_bx_var = tk.StringVar(value="")
        self._patrol_by_var = tk.StringVar(value="")
        def _save_ab_coords():
            try:
                ax, ay = int(self._patrol_ax_var.get()), int(self._patrol_ay_var.get())
                bx, by = int(self._patrol_bx_var.get()), int(self._patrol_by_var.get())
            except ValueError:
                return
            self.filters_config["patrol_ab_point_a"] = [ax, ay]
            self.filters_config["patrol_ab_point_b"] = [bx, by]
            self._sync_net_farm_controller()
        def _use_cur_pos(which):
            w_obj = getattr(self.feed, "world", None)
            if w_obj is None or w_obj.player is None:
                return
            cx, cy = map(round, w_obj.player.cell())
            if which == "A":
                self._patrol_ax_var.set(str(cx))
                self._patrol_ay_var.set(str(cy))
            else:
                self._patrol_bx_var.set(str(cx))
                self._patrol_by_var.set(str(cy))
            _save_ab_coords()
            self._patrol_ab_status_var.set(f"Ponto {which} definido em ({cx}, {cy}).")
        for lbl_p, vx_var, vy_var, which_p in (
            ("Ponto A:", self._patrol_ax_var, self._patrol_ay_var, "A"),
            ("Ponto B:", self._patrol_bx_var, self._patrol_by_var, "B"),
        ):
            pr = row(sub_patrol)
            label(pr, lbl_p).pack(side="left")
            ex = tk.Entry(pr, textvariable=vx_var, width=4, bg=surface, fg=fg, insertbackground=fg, relief="flat", font=font)
            ey = tk.Entry(pr, textvariable=vy_var, width=4, bg=surface, fg=fg, insertbackground=fg, relief="flat", font=font)
            self._bind_hud_entry(ex, surface)
            self._bind_hud_entry(ey, surface)
            ex._hud_finish = _save_ab_coords
            ey._hud_finish = _save_ab_coords
            ex.pack(side="left", padx=2)
            ey.pack(side="left", padx=2)
            button(pr, "Usar Posição Atual", lambda w_p=which_p: _use_cur_pos(w_p))
        tk.Label(sub_patrol, textvariable=self._patrol_ab_status_var, bg=bg, fg="#93c5fd",
                 font=("Segoe UI", 8), wraplength=240, justify="left").pack(fill="x", pady=(1, 2))
        sub_check(sub_patrol, "Coletar itens no caminho (Loot)", "patrol_ab_loot",
                  "Se desmarcado junto com Farm, apenas patrulha entre A e B.")
        sub_check(sub_patrol, "Atacar monstros no caminho (Farm)", "patrol_ab_farm",
                  "Ataca monstros encontrados durante a patrulha A↔B.")
        def _toggle_patrol_ab():
            _save_ab_coords()
            pt_a_cur = self.filters_config.get("patrol_ab_point_a")
            pt_b_cur = self.filters_config.get("patrol_ab_point_b")
            cur = bool(self.filters_config.get("patrol_ab_enabled", False))
            new_en = (not cur) and bool(pt_a_cur and pt_b_cur)
            if not cur and not (pt_a_cur and pt_b_cur):
                self._patrol_ab_status_var.set("Defina os Pontos A e B nesta sessão antes de ativar.")
                return
            self.filters_config["patrol_ab_enabled"] = new_en
            self.filters_config["nav_mode"] = "WAYPOINT_PATROL" if new_en else "EXPLORE_MAP"
            if new_en:
                self._resume_hud_automation()
            self._sync_net_farm_controller()
            self._patrol_ab_status_var.set("Patrulha A↔B (WAYPOINT_PATROL) ATIVA." if new_en else "Exploração Livre (EXPLORE_MAP) ativa.")
        sub_button(sub_patrol, "Iniciar / Parar Patrulha A↔B", _toggle_patrol_ab,
                   "Alterna o modo Patrulha A↔B usando os pontos e toggles configurados.")
        self._hud_btns["auto_patrol"] = sub_button(sub_patrol, "Patrulha livre", self._toggle_auto_patrol)
        self._hud_btns["minimap_nav"] = sub_button(sub_patrol, "Minimapa Nav", self._toggle_minimap_nav)

        sub_kafra = add_submenu("Kafra")
        stor_row = row(sub_kafra)
        label(stor_row, "Armazém:").pack(side="left")
        stor_var = tk.StringVar(value=f"Armazém {self.filters_config.get('kafra_storage_number', 3)}")
        menu(stor_row, stor_var, ("Armazém 1", "Armazém 2", "Armazém 3"),
             lambda v: (self._save_hud_setting("kafra_storage_number", int(v.split()[-1])), self._sync_net_farm_controller()))
        help_icon(stor_row, "Seleciona qual armazém da Kafra abrir (1, 2 ou 3) antes de enviar 0x023B.")
        pin_row = row(sub_kafra)
        label(pin_row, "PIN Armazém:").pack(side="left")
        pin_ent = tk.Entry(pin_row, width=8, show="•", bg=surface, fg=fg,
                           insertbackground=fg, relief="flat", font=font)
        pin_ent.insert(0, str(self.filters_config.get("kafra_pin") or ""))
        pin_ent.pack(side="left", padx=(4, 4))
        self._bind_hud_entry(pin_ent, surface)
        self._kafra_pin_status_var = tk.StringVar(value="")
        self._kafra_pin_status_lbl = tk.Label(
            pin_row, textvariable=self._kafra_pin_status_var, bg=bg, fg="#22c55e",
            font=("Segoe UI", 8, "bold"),
        )
        def _update_pin_status():
            h = str(self.filters_config.get("kafra_pin_hash_hex") or "").strip()
            has_hash = len(h) == 64
            self._kafra_pin_status_var.set("Hash OK" if has_hash else "Sem hash")
            self._kafra_pin_status_lbl.configure(fg="#22c55e" if has_hash else "#f59e0b")
        self._update_kafra_pin_status = _update_pin_status
        _update_pin_status()
        def _save_kafra_pin():
            raw = pin_ent.get().strip()
            val = raw if re.fullmatch(r"[0-9]*", raw) else str(self.filters_config.get("kafra_pin") or "")
            prev = str(self.filters_config.get("kafra_pin") or "")
            pin_ent.delete(0, tk.END)
            pin_ent.insert(0, val)
            self._save_hud_setting("kafra_pin", val)
            if val != prev:
                self._save_hud_setting("kafra_pin_hash_hex", "")
                self._save_hud_setting("kafra_pin_32_hex", "")
                self._save_hud_setting("kafra_pin_32_for", "")
            _update_pin_status()
            self._sync_net_farm_controller()
        pin_ent._hud_finish = _save_kafra_pin
        def _clear_kafra_pin():
            pin_ent.delete(0, tk.END)
            self._save_hud_setting("kafra_pin", "")
            self._save_hud_setting("kafra_pin_hash_hex", "")
            self._save_hud_setting("kafra_pin_32_hex", "")
            self._save_hud_setting("kafra_pin_32_for", "")
            _update_pin_status()
            self._sync_net_farm_controller()
        button(pin_row, "Limpar", _clear_kafra_pin)
        self._kafra_pin_status_lbl.pack(side="left", padx=(4, 0))
        help_icon(pin_row, "PIN numérico do armazém. O hash 0x023B é salvo automaticamente ao abrir pela 1ª vez.")
        rule_map = {
            "Guardar Tudo (exceto mantidos)": "all",
            "Apenas Tier 2 (Manter Tier 1)": "tier2_only",
            "Apenas Lista de Depósito": "deposit_list",
        }
        rule_rev = {v: k for k, v in rule_map.items()}
        rule_row = row(sub_kafra)
        label(rule_row, "Regra:").pack(side="left")
        rule_var = tk.StringVar(value=rule_rev.get(self.filters_config.get("kafra_deposit_rule", "all"), "Guardar Tudo (exceto mantidos)"))
        menu(rule_row, rule_var, tuple(rule_map.keys()),
             lambda v: (self._save_hud_setting("kafra_deposit_rule", rule_map.get(v, "all")), self._sync_net_farm_controller()))
        help_icon(rule_row, "Define quais itens do inventário serão depositados no armazém da Kafra.")
        kafra_w_row = row(sub_kafra)
        auto_k_var = tk.BooleanVar(value=bool(self.filters_config.get("auto_store_kafra", False)))
        tk.Checkbutton(kafra_w_row, text="Auto Kafra com peso ≥", variable=auto_k_var,
                       command=guard(lambda: (self._save_hud_setting("auto_store_kafra", auto_k_var.get()), self._sync_net_farm_controller())),
                       bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                       selectcolor=surface, font=font, bd=0, highlightthickness=0,
                       anchor="w", takefocus=False).pack(side="left")
        k_wt_ent = entry(kafra_w_row, 4)
        k_wt_ent.insert(0, str(self.filters_config.get("kafra_trigger_weight_pct", 75)))
        def _save_k_wt():
            try:
                val = max(1, min(100, int(k_wt_ent.get().strip())))
            except ValueError:
                val = int(self.filters_config.get("kafra_trigger_weight_pct", 75))
            k_wt_ent.delete(0, tk.END)
            k_wt_ent.insert(0, str(val))
            self._save_hud_setting("kafra_trigger_weight_pct", val)
            self._sync_net_farm_controller()
        k_wt_ent._hud_finish = _save_k_wt
        label(kafra_w_row, "%").pack(side="left")
        help_icon(kafra_w_row, "Vai automaticamente à Kafra mais próxima ao atingir essa porcentagem de peso.")

        prot_hdr = row(sub_kafra)
        label(prot_hdr, "Itens Protegidos (Não guardar na Kafra)").pack(side="left")
        help_icon(prot_hdr, "Tudo que não estiver equipado será guardado na Kafra, exceto os IDs protegidos abaixo e itens intransferíveis.")
        prot_list_frame = tk.Frame(sub_kafra, bg=bg)
        prot_list_frame.pack(fill="x", pady=(1, 2))
        prot_add_row = row(sub_kafra)
        label(prot_add_row, "ID:").pack(side="left")
        prot_id_ent = entry(prot_add_row, 8)
        prot_inv_hdr = row(sub_kafra)
        label(prot_inv_hdr, "Proteger da mochila:").pack(side="left")
        prot_inv_frame = tk.Frame(sub_kafra, bg=bg)
        prot_inv_frame.pack(fill="x", pady=(1, 2))

        def _get_prot_ids() -> list[int]:
            raw = self.filters_config.get("kafra_protected_items", [601, 602])
            if not isinstance(raw, list):
                return [601, 602]
            return sorted({int(x) for x in raw if str(x).strip().isdigit() and int(x) > 0})

        def _save_prot_ids(new_ids: list[int]):
            clean = sorted({int(x) for x in new_ids if int(x) > 0})
            self._save_hud_setting("kafra_protected_items", clean)
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None:
                ctrl.set_options(kafra_protected_items=clean)
            self._sync_net_farm_controller()
            _render_prot_ui()

        def _add_prot_id(iid: int):
            if iid <= 0:
                return
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None and hasattr(ctrl, "add_kafra_protected_item"):
                clean = ctrl.add_kafra_protected_item(iid)
                self._save_hud_setting("kafra_protected_items", clean)
                _render_prot_ui()
                return
            cur = _get_prot_ids()
            if iid not in cur:
                cur.append(iid)
            _save_prot_ids(cur)

        def _remove_prot_id(iid: int):
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None and hasattr(ctrl, "remove_kafra_protected_item"):
                clean = ctrl.remove_kafra_protected_item(iid)
                self._save_hud_setting("kafra_protected_items", clean)
                _render_prot_ui()
                return
            _save_prot_ids([x for x in _get_prot_ids() if x != iid])

        def _add_prot_from_entry():
            raw = prot_id_ent.get().strip()
            if raw.isdigit() and int(raw) > 0:
                _add_prot_id(int(raw))
                prot_id_ent.delete(0, tk.END)

        def _render_prot_ui():
            for child in prot_list_frame.winfo_children():
                child.destroy()
            prot_ids = _get_prot_ids()
            if not prot_ids:
                label(row(prot_list_frame), "(Nenhum item protegido)").pack(side="left")
            else:
                for iid in prot_ids:
                    r_p = row(prot_list_frame)
                    iname = self._item_name(iid) or f"Item #{iid}"
                    label(r_p, f"{iid} — {iname}").pack(side="left")
                    button(r_p, "X", lambda x=iid: _remove_prot_id(x))
            for child in prot_inv_frame.winfo_children():
                child.destroy()
            world = getattr(getattr(self, "feed", None), "world", None)
            inv_snap = {}
            if world is not None:
                with world.lock:
                    inv_snap = dict(getattr(world, "inventory", {}) or {})
            seen: set[int] = set(prot_ids)
            shown = 0
            for _idx, item in sorted(inv_snap.items()):
                nid = int(item[0])
                cnt = int(item[1]) if len(item) > 1 else 1
                equipped = bool(item[3]) if len(item) > 3 else False
                if equipped or cnt <= 0 or nid <= 0 or nid in seen:
                    continue
                seen.add(nid)
                iname = self._item_name(nid) or f"#{nid}"
                short = iname[:18] + ("…" if len(iname) > 18 else "")
                r_i = row(prot_inv_frame)
                button(r_i, f"+ {nid} — {short}", lambda x=nid: _add_prot_id(x))
                shown += 1
                if shown >= 6:
                    break
            if shown == 0:
                label(row(prot_inv_frame), "(Sem novos itens na mochila)").pack(side="left")

        prot_id_ent._hud_finish = _add_prot_from_entry
        button(prot_add_row, "+ Proteger", _add_prot_from_entry)
        button(prot_inv_hdr, "↻", _render_prot_ui)
        _render_prot_ui()

        sub_button(sub_kafra, "Ir para Kafra Agora", lambda: (self._close_hud_submenu(), self._request_kafra_storage()),
                   "Inicia imediatamente a rota e depósito no armazém da Kafra.")

        sub_lists = add_submenu("Combate/Listas")
        for title in ("Catálogo GRF", "Mobs W/B", "Itens W/B", "Skills", "NPCs", "Mapas", "Resumo"):
            self._hud_drawer_buttons[title] = sub_button(
                sub_lists, title, lambda t=title: (self._close_hud_submenu(), self._toggle_hud_drawer(t)))
        sub_button(sub_lists, "Mapa Mundi", lambda: (
            self._close_hud_submenu(),
            self._toggle_hud_drawer("Mapas") if self._hud_active_drawer != "Mapas" else None,
            getattr(self, "_open_world_map_drawer_cb", lambda: None)(),
        ))
        sub_button(sub_lists, "Parar Tudo", lambda: (self._close_hud_submenu(), self._stop_hud_actions()))

        def add_drawer(title, create_button=False):
            frame = tk.Frame(drawer_body, bg=bg, padx=10, pady=6)
            self._hud_drawer_frames[title] = frame
            if create_button:
                self._hud_drawer_buttons[title] = button(strip, title, lambda t=title: self._toggle_hud_drawer(t))
            return frame

        skills_page = add_drawer("Skills")
        tk.Label(skills_page, text="Skills do Auto-Farm", bg=bg, fg=fg,
                 font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        self._skills_listbox = tk.Listbox(skills_page, bg=surface, fg=fg, selectbackground=purple,
                                          selectforeground=fg, bd=0, highlightthickness=0, height=4,
                                          font=font, exportselection=False)
        self._skills_listbox.pack(fill="x", pady=(0, 4))
        skills_btn_row = row(skills_page)
        self._skill_selected_idx = 0 if self.skills_config else None

        skill_vars = {
            "enabled": tk.BooleanVar(value=True),
            "name": tk.StringVar(value=""),
            "hotkey": tk.StringVar(value="F1"),
            "mode": tk.StringVar(value=SKILL_MODES[0]),
            "repeat_until_success": tk.BooleanVar(value=True),
        }

        repeat_chk = tk.Checkbutton(
            skills_page,
            text="Repetir até funcionar / roubar (máx. 3x)",
            variable=skill_vars["repeat_until_success"],
            bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
            selectcolor=surface, font=font, bd=0, highlightthickness=0,
            anchor="w", takefocus=False,
        )

        def update_repeat_visibility(*_args):
            if skill_vars["mode"].get() == "Pré-Combate (Abertura / Furto)":
                if not repeat_chk.winfo_ismapped():
                    repeat_chk.pack(anchor="w", pady=(2, 0), before=self._skills_status)
            elif repeat_chk.winfo_ismapped():
                repeat_chk.pack_forget()

        def refresh_skills_list():
            self._skills_listbox.delete(0, tk.END)
            for idx, slot in enumerate(self.skills_config):
                flag = "ON" if slot["enabled"] else "OFF"
                tag = slot["name"] or f"Skill #{idx + 1}"
                id_tag = f" #{slot['skill_id']}" if slot.get("skill_id") else ""
                self._skills_listbox.insert(tk.END, f"[{flag}] {slot['hotkey']} • {tag}{id_tag} ({slot['mode'][:11]})")
            if self.skills_config and self._skill_selected_idx is not None and 0 <= self._skill_selected_idx < len(self.skills_config):
                self._skills_listbox.selection_set(self._skill_selected_idx)

        def load_slot_into_form(idx):
            if idx is None or not (0 <= idx < len(self.skills_config)):
                return
            slot = self.skills_config[idx]
            skill_vars["enabled"].set(slot["enabled"])
            skill_vars["name"].set(slot["name"])
            skill_vars["hotkey"].set(slot["hotkey"])
            skill_vars["mode"].set(slot["mode"])
            skill_vars["repeat_until_success"].set(slot.get("repeat_until_success", True))
            update_repeat_visibility()
            learned = slot.get("skill_id", 0)
            self._skills_status.configure(
                text=f"Skill ID aprendido via TCP: #{learned}" if learned else "Skill ID e delay detectados automaticamente via TCP."
            )

        def on_skill_select(_evt=None):
            sel = self._skills_listbox.curselection()
            if sel:
                self._skill_selected_idx = sel[0]
                load_slot_into_form(self._skill_selected_idx)

        self._skills_listbox.bind("<<ListboxSelect>>", guard(on_skill_select))

        def add_skill_slot():
            new_slot = normalize_skill_slot({"name": f"Skill {len(self.skills_config) + 1}", "hotkey": "F2"})
            self.skills_config.append(new_slot)
            self._skill_selected_idx = len(self.skills_config) - 1
            save_skills_config(self.skills_config)
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None:
                ctrl.set_options(skills_config=list(self.skills_config))
            refresh_skills_list()
            load_slot_into_form(self._skill_selected_idx)

        def remove_skill_slot():
            idx = self._skill_selected_idx
            if idx is not None and 0 <= idx < len(self.skills_config):
                self.skills_config.pop(idx)
                self._skill_cooldowns.clear()
                self._skill_selected_idx = (min(idx, len(self.skills_config) - 1) if self.skills_config else None)
                save_skills_config(self.skills_config)
                refresh_skills_list()
                if self._skill_selected_idx is not None:
                    load_slot_into_form(self._skill_selected_idx)

        def save_skill_slot():
            idx = self._skill_selected_idx
            existing = self.skills_config[idx] if (idx is not None and 0 <= idx < len(self.skills_config)) else {}
            raw = {
                **existing,
                "enabled": skill_vars["enabled"].get(),
                "name": skill_vars["name"].get(),
                "hotkey": skill_vars["hotkey"].get(),
                "mode": skill_vars["mode"].get(),
                "repeat_until_success": skill_vars["repeat_until_success"].get(),
            }
            if existing.get("mode") != raw["mode"]:
                raw.pop("skill_range", None)
            slot = normalize_skill_slot(raw)
            if idx is not None and 0 <= idx < len(self.skills_config):
                self.skills_config[idx] = slot
            else:
                self.skills_config.append(slot)
                self._skill_selected_idx = len(self.skills_config) - 1
            save_skills_config(self.skills_config)
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None:
                ctrl.set_options(skills_config=list(self.skills_config))
            refresh_skills_list()
            load_slot_into_form(self._skill_selected_idx)
            self._skills_status.configure(text=f"Skill '{slot['name'] or slot['hotkey']}' salva.")

        button(skills_btn_row, "+ Nova", add_skill_slot)
        button(skills_btn_row, "Remover", remove_skill_slot)
        button(skills_btn_row, "Salvar", save_skill_slot)

        tk.Checkbutton(skills_page, text="Ativa", variable=skill_vars["enabled"],
                       bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                       selectcolor=surface, font=font, bd=0, highlightthickness=0,
                       anchor="w", takefocus=False).pack(anchor="w")

        r1 = row(skills_page)
        label(r1, "Nome").pack(side="left")
        tk.Entry(r1, textvariable=skill_vars["name"], width=16, bg=surface, fg=fg,
                 insertbackground=fg, relief="flat", font=font).pack(side="left", padx=(4, 8))
        label(r1, "Tecla").pack(side="left")
        hk_menu = tk.OptionMenu(r1, skill_vars["hotkey"], *SKILL_HOTKEYS)
        hk_menu.configure(bg=surface, fg=fg, activebackground=purple, activeforeground=fg,
                          highlightthickness=0, bd=0, font=font, takefocus=False)
        hk_menu["menu"].configure(bg=surface, fg=fg, activebackground=purple, activeforeground=fg, font=font)
        hk_menu.pack(side="left", padx=(4, 0))

        r2 = row(skills_page)
        label(r2, "Modo").pack(side="left")
        mode_menu = tk.OptionMenu(r2, skill_vars["mode"], *SKILL_MODES)
        mode_menu.configure(bg=surface, fg=fg, activebackground=purple, activeforeground=fg,
                            highlightthickness=0, bd=0, font=font, takefocus=False, width=32)
        mode_menu["menu"].configure(bg=surface, fg=fg, activebackground=purple, activeforeground=fg, font=font)
        mode_menu.pack(side="left", padx=(4, 0))

        self._skills_status = label(skills_page, "Skill ID e delay detectados automaticamente via TCP.", purple)
        self._skills_status.pack(fill="x", pady=(4, 0))
        skill_vars["mode"].trace_add("write", update_repeat_visibility)
        update_repeat_visibility()
        refresh_skills_list()
        if self._skill_selected_idx is not None:
            load_slot_into_form(self._skill_selected_idx)

        maps = add_drawer("Mapas")
        label(maps, "Viagem usa Play/Pause e independe da patrulha livre.").pack(anchor="w")
        city_row = row(maps)
        label(city_row, "Cidade").pack(side="left")
        cities = ("Prontera", "Izlude", "Geffen", "Payon", "Morocc", "Alberta", "Aldebaran",
                  "Rachel", "Veins", "Juno", "Comodo", "Einbroch", "Lighthalzen", "Hugel")
        city = tk.StringVar(value="Izlude")
        menu(city_row, city, cities)
        button(city_row, "Viajar",
               lambda: self._hud_travel("yuno" if city.get() == "Juno" else city.get(), "travel"), "right")

        def search(parent, maps_only=False):
            label(parent, "Monstro ou mapa" if maps_only else "Buscar Monstro / Carta / Item",
                  purple).pack(fill="x")
            controls = row(parent)
            field = entry(controls)
            results = listbox(parent, 4 if maps_only else 2)

            def find(*_):
                query = field.get().strip()
                rows = []
                if query:
                    world = getattr(self.feed, "world", None)
                    level = getattr(getattr(world, "player", None), "base_level", 1) or 1
                    if maps_only:
                        known_maps = {name for pair in MAP_PORTALS for name in pair}
                        for portal in self.world_routes_data.get("portals", ()):
                            known_maps.update((portal["from_map"], portal["to_map"]))
                        known_maps.update(self.world_routes_data.get("aliases", {}).values())
                        region_entries = {
                            e["map_name"]: e for e in self.world_map_regions_data.get("maps", ())
                            if isinstance(e, dict) and e.get("map_name")
                        }
                        known_maps.update(region_entries.keys())
                        q_low = query.casefold()
                        for name in sorted(known_maps):
                            entry = region_entries.get(name, {})
                            label_txt = entry.get("label") or name
                            aliases_txt = " ".join(entry.get("aliases", ()))
                            if (q_low in name.casefold() or q_low in label_txt.casefold()
                                    or q_low in aliases_txt.casefold()):
                                disp = f"{label_txt} ({name})" if label_txt != name else name
                                rows.append((name, disp))
                    for mob in search_mob_catalog(query, base_level=level):
                        matched = mob.get("matched_drop")
                        suffix = f" · {matched['item_name']} ({matched['rate']:.2f}%)" if matched else ""
                        rows.append((mob["job_id"], f"{mob['name']} · Nv. {mob['level']}{suffix}", mob))
                self._set_hud_list(results, rows[:40])
                if results.size():
                    results.selection_clear(0, tk.END)
                    results.selection_set(0)
                    results.see(0)

            def travel(mode):
                selected = selection(results)
                if selected and len(selected) == 3:
                    mob = selected[2]
                    spawns = mob.get("spawns") or ()
                    aliases = self.world_routes_data.get("aliases", {})
                    target = aliases.get(mob["name"].lower()) or (spawns[0] if spawns else "")
                    if not target:
                        self._click_debug(f"BUSCA: Nenhum mapa encontrado para {mob['name']}")
                elif selected:
                    target = selected[0]
                else:
                    target = field.get().strip() if maps_only else ""
                if target:
                    self._hud_travel(target, mode)

            def focus():
                selected = selection(results)
                if selected:
                    self.mob_whitelist.add(selected[0])
                    self._mob_filter_mode = "Whitelist"
                    mob_mode.set("Whitelist")
                    update_filters()

            def ir_farmar():
                selected = selection(results)
                if not selected or len(selected) < 3:
                    return
                mob = selected[2]
                matched = mob.get("matched_drop")
                if matched and set_item_tier_in_store is not None:
                    mid = matched.get("item_id") or matched.get("id")
                    if not mid and matched.get("item_name") and self._grf_catalog_index is not None:
                        mid = self._grf_catalog_index.get_item_id_by_name(str(matched["item_name"]).strip())
                    if mid:
                        self.item_tiers = set_item_tier_in_store(int(mid), 1, getattr(self, "item_tiers", None))
                self.mob_whitelist.clear()
                self.mob_whitelist.add(int(mob["job_id"]))
                self._mob_filter_mode = "Whitelist"
                mob_mode.set("Whitelist")
                update_filters()
                spawns = mob.get("spawns") or ()
                aliases = self.world_routes_data.get("aliases", {})
                target = aliases.get(mob["name"].lower()) or (spawns[0] if spawns else "")
                if target:
                    self._hud_travel(target, "farm")
                else:
                    self._click_debug(f"BUSCA: Nenhum mapa encontrado para {mob['name']}")

            field._hud_submit = find
            field._hud_changed = lambda: results.selection_clear(0, tk.END)
            button(controls, "Buscar", find)
            actions = row(parent)
            if maps_only:
                button(actions, "Viajar", lambda: travel("travel"))
                button(actions, "Viajar & Farmar", lambda: travel("farm"))
                results.bind("<Double-Button-1>", guard(lambda _event: travel("farm")))
            else:
                button(actions, "Ir Farmar", ir_farmar)
                button(actions, "Focar Monstro", focus)
                button(actions, "Ir para Mapa", lambda: travel("travel"))

        search(maps, maps_only=True)
        coord = row(maps)
        label(coord, "X").pack(side="left")
        x = entry(coord, 5)
        label(coord, "Y").pack(side="left")
        y = entry(coord, 5)
        button(coord, "Ir Andando", lambda: self._hud_walk_to(x.get(), y.get()))
        navi = row(maps)
        label(navi, "/navi").pack(side="left")
        command = entry(navi)
        command._hud_submit = lambda: self._hud_navi(command.get())
        button(navi, "Ir (/navi)", lambda: self._hud_navi(command.get()))

        world_map = tk.Frame(drawer_body, bg=bg, padx=10, pady=6)
        self._open_world_map_drawer_cb = lambda: self._show_hud_world_map(maps, world_map)
        button(row(maps), "Mapa Mundi", self._open_world_map_drawer_cb)
        map_controls = row(world_map)
        button(map_controls, "Voltar", lambda: self._show_hud_world_map(world_map, maps))
        region_bar = row(world_map)
        region_buttons = {}
        map_target = tk.StringVar(value="")
        map_notice = tk.StringVar(value="Selecione um mapa/cidade ou use Ctrl+Clique no Mapa-Múndi.")
        self._world_map_hud_target_var = map_target
        self._world_map_hud_notice_var = map_notice
        wm_list_frame = tk.Frame(world_map, bg=bg)
        wm_list_frame.pack(fill="x", pady=(0, 3))
        wm_listbox = tk.Listbox(
            wm_list_frame, bg=surface, fg=fg, selectbackground=purple, selectforeground="#ffffff",
            relief="flat", bd=0, highlightthickness=0, font=("Segoe UI", 8), height=4,
        )
        wm_listbox.pack(fill="x")
        canvas = tk.Canvas(world_map, bg=surface, highlightthickness=0, width=420, height=280)
        canvas.pack(fill="both", expand=True)
        tk.Label(world_map, textvariable=map_notice, bg=bg, fg="#cbd5e1", font=("Segoe UI", 8),
                 anchor="w").pack(fill="x", pady=(2, 0))
        self._wm_pil_image = None
        self._wm_tk_image = None
        self._wm_img_rect = (0, 0, 420, 280)
        try:
            from io import BytesIO
            from PIL import Image, ImageTk
            from grf_reader import GrfReader
            for cand_grf in (Path(r"D:\Jogos\Ragnarok\data.grf"), Path("data.grf")):
                if cand_grf.is_file():
                    grf = GrfReader(cand_grf)
                    try:
                        raw_tex = None
                        for tex_path in (
                            r"data\texture\유저인터페이스\worldmap.jpg",
                            r"data\texture\유저인터페이스\worldmap.bmp",
                        ):
                            if tex_path in grf:
                                raw_tex = grf.read(tex_path)
                                break
                        if raw_tex:
                            self._wm_pil_image = Image.open(BytesIO(raw_tex)).convert("RGB")
                    finally:
                        grf.close()
                    break
        except Exception:
            self._wm_pil_image = None

        cand_row = row(world_map)
        label(cand_row, "Candidato:").pack(side="left")
        self._world_map_cand_var = tk.StringVar(value="—")
        cand_frame = tk.Frame(cand_row, bg=bg)
        cand_frame.pack(side="left", fill="x", expand=True)

        def refresh_candidates_ui():
            for w in cand_frame.winfo_children():
                w.destroy()
            cands = self._world_map_candidates[:5]
            if not cands:
                tk.Label(cand_frame, text="—", bg=bg, fg="#94a3b8", font=("Segoe UI", 8)).pack(side="left", padx=4)
                return
            for cand in cands:
                m_id = cand["map_name"]
                lbl = cand.get("label") or m_id
                short = lbl if len(lbl) <= 14 else m_id
                btn_bg = purple if map_target.get() == m_id else surface
                tk.Button(
                    cand_frame, text=short, bg=btn_bg, fg=fg, relief="flat", bd=0,
                    font=("Segoe UI", 7), padx=4, pady=1, cursor="hand2",
                    command=guard(lambda m=m_id, c=cand: (
                        map_target.set(m),
                        map_notice.set(f"{c.get('label', m)} [{c.get('region', '')}]"),
                        refresh_candidates_ui(),
                    ))
                ).pack(side="left", padx=1)

        self._refresh_world_map_candidates_ui = refresh_candidates_ui

        def draw_world_map(_event=None):
            canvas.delete("all")
            w = max(1, canvas.winfo_width())
            h = max(1, canvas.winfo_height())
            img_x, img_y, img_w, img_h = 0, 0, w, h
            if self._wm_pil_image is not None:
                from PIL import Image, ImageTk
                tw, th = self._wm_pil_image.size
                scale = min(w / float(tw), h / float(th))
                img_w = max(1, int(round(tw * scale)))
                img_h = max(1, int(round(th * scale)))
                img_x = (w - img_w) // 2
                img_y = (h - img_h) // 2
                resized = self._wm_pil_image.resize((img_w, img_h), Image.Resampling.BILINEAR)
                self._wm_tk_image = ImageTk.PhotoImage(resized)
                canvas.create_image(img_x, img_y, anchor="nw", image=self._wm_tk_image)
            self._wm_img_rect = (img_x, img_y, img_w, img_h)
            entries = self._get_world_map_region_entries(self._world_map_region)
            wm_listbox.delete(0, tk.END)
            for entry in entries:
                lbl = entry.get("label") or entry["map_name"]
                wm_listbox.insert(tk.END, f"{lbl} ({entry['map_name']})")
            if not entries:
                canvas.create_text(w // 2, h // 2, text="Sem mapas nesta região", fill=fg, font=font)
                return
            layer_colors = {
                "city": ("#3b2f63", "#00F0FF"),
                "field": ("#1f2937", "#00FF88"),
                "factory_lab": ("#3b2430", "#FF2A55"),
                "dungeon": ("#2d223b", "#D400FF"),
                "submap": ("#1e3a3a", "#FFD700"),
            }
            for entry in entries:
                rx = entry.get("rx", 0.5)
                ry = entry.get("ry", 0.5)
                px_e = img_x + rx * img_w
                py_e = img_y + ry * img_h
                r_px = 4 if entry.get("layer") != "city" else 6
                _, out_c = layer_colors.get(entry.get("layer", "field"), ("#2b2543", purple))
                canvas.create_oval(px_e - r_px, py_e - r_px, px_e + r_px, py_e + r_px,
                                   fill="", outline=out_c, width=2 if entry.get("layer") == "city" else 1)
                if entry.get("layer") == "city":
                    canvas.create_text(px_e, py_e - 9, fill="#F8FAFC",
                                       text=entry.get("label") or entry["map_name"], font=("Segoe UI", 7, "bold"))

        def set_region(reg_key):
            self._world_map_region = reg_key
            for k, btn in region_buttons.items():
                btn.configure(bg=purple if k == reg_key else surface)
            draw_world_map()

        for reg_key, reg_label in WORLD_MAP_REGION_LABELS.items():
            short_lbl = {"all": "Todas", "rune_midgarts": "Midgarts", "schwartzvalt": "Schwartz.",
                         "arunafeltz": "Arunaf.", "dungeons_submaps": "Dungeons"}.get(reg_key, reg_label)
            region_buttons[reg_key] = tk.Button(
                region_bar, text=short_lbl, bg=purple if reg_key == self._world_map_region else surface,
                fg=fg, activebackground=blue, activeforeground="#ffffff", relief="flat", bd=0,
                font=("Segoe UI", 8), padx=4, pady=1, cursor="hand2",
                command=guard(lambda k=reg_key: set_region(k))
            )
            region_buttons[reg_key].pack(side="left", padx=1)

        def _canvas_to_rx_ry(event):
            img_x, img_y, img_w, img_h = self._wm_img_rect
            rx = max(0.0, min(1.0, (event.x - img_x) / float(max(1, img_w))))
            ry = max(0.0, min(1.0, (event.y - img_y) / float(max(1, img_h))))
            return rx, ry

        def hover_map(event):
            rx, ry = _canvas_to_rx_ry(event)
            cands = self._get_world_map_candidates(rx, ry, region_filter=self._world_map_region)
            canvas.delete("wm_hover")
            if not cands:
                return
            best = cands[0]
            img_x, img_y, img_w, img_h = self._wm_img_rect
            hx = img_x + best.get("rx", 0.5) * img_w
            hy = img_y + best.get("ry", 0.5) * img_h
            lbl = f"{best.get('label', best['map_name'])} [{best['map_name']}]"
            canvas.create_oval(hx - 8, hy - 8, hx + 8, hy + 8, outline="#FFD700", width=2, tags="wm_hover")
            tx = max(60, min(canvas.winfo_width() - 60, hx))
            ty = max(14, hy - 16)
            canvas.create_text(tx, ty, text=lbl, fill="#FFD700", font=("Segoe UI", 8, "bold"), tags="wm_hover")

        def select_map(event):
            rx, ry = _canvas_to_rx_ry(event)
            cands = self._get_world_map_candidates(rx, ry, region_filter=self._world_map_region)
            if not cands:
                msg = f"Nenhum mapa mapeado em ({rx:.3f}, {ry:.3f})"
                print(f"[WorldMap] {msg}", flush=True)
                map_notice.set(msg)
                self._world_map_candidates = []
                refresh_candidates_ui()
                return
            self._world_map_candidates = cands
            best = cands[0]
            map_target.set(best["map_name"])
            extra = f" (+{len(cands) - 1} próximos)" if len(cands) > 1 else ""
            map_notice.set(f"{best.get('label', best['map_name'])} [{best.get('region', '')}]{extra}")
            refresh_candidates_ui()
            self._show_world_map_popup(best, event.x_root, event.y_root, candidates=cands)

        def select_list_map(_event=None):
            sel = wm_listbox.curselection()
            if not sel:
                return
            entries = self._get_world_map_region_entries(self._world_map_region)
            if 0 <= sel[0] < len(entries):
                entry = entries[sel[0]]
                map_target.set(entry["map_name"])
                map_notice.set(f"{entry.get('label', entry['map_name'])} [{entry.get('region', '')}]")

        wm_listbox.bind("<<ListboxSelect>>", guard(select_list_map))
        canvas.bind("<Configure>", guard(draw_world_map))
        canvas.bind("<Motion>", guard(hover_map))
        canvas.bind("<Button-1>", guard(select_map))
        button(map_controls, "Viajar", lambda: self._hud_travel(map_target.get(), "travel"))
        button(map_controls, "Viajar e Farmar", lambda: self._hud_travel(map_target.get(), "farm"))

        catalog_page = add_drawer("Catálogo GRF")
        if VisualCatalogPanel is not None and self._grf_catalog_index is not None:
            self._visual_catalog_panel = VisualCatalogPanel(
                catalog_page,
                self._grf_catalog_index,
                drop_whitelist=self.drop_whitelist,
                drop_blacklist=self.drop_blacklist,
                mob_whitelist=self.mob_whitelist,
                mob_blacklist=self.mob_blacklist,
                on_change=update_filters,
                item_tier_fn=getattr(self, "classify_item_tier", None),
                item_tiers=getattr(self, "item_tiers", None),
                bind_entry_fn=self._bind_hud_entry,
                bg=bg,
                surface=surface,
                fg=fg,
                accent=purple,
            )
            self._visual_catalog_panel.pack(fill="both", expand=True)
        else:
            label(catalog_page, "Catálogo GRF indisponível.", "#f59e0b").pack(fill="x")

        mobs = add_drawer("Mobs W/B")
        mob_mode = tk.StringVar(value=self._mob_filter_mode)
        mode = row(mobs)
        label(mode, "Modo").pack(side="left")
        menu(mode, mob_mode, ("Todos", "Whitelist", "Blacklist"),
             lambda value: (setattr(self, "_mob_filter_mode", value), update_filters()))
        label(mobs, "Monstros Vivos Agora", purple).pack(fill="x")
        if VisualIconList is not None:
            self._mobs_listbox = VisualIconList(
                mobs, self._grf_catalog_index, kind="mob", height=110,
                actions=[
                    ("+W", lambda k: (self.mob_whitelist.add(int(k)), self.mob_blacklist.discard(int(k)), update_filters()) if isinstance(k, int) else None),
                    ("+B", lambda k: (self.mob_blacklist.add(int(k)), self.mob_whitelist.discard(int(k)), update_filters()) if isinstance(k, int) else None),
                ],
                bg=bg, surface=surface, fg=fg, select_bg=blue,
            )
            self._mobs_listbox.pack(fill="both", expand=True, pady=2)
        else:
            self._mobs_listbox = listbox(mobs, 6)
            quick_filters(row(mobs), self._mobs_listbox, self.mob_whitelist, self.mob_blacklist)
        white, black = split(mobs)
        filter_list(white, "Whitelist de Monstros", self.mob_whitelist, self.mob_whitelist_names,
                    self.names.get("mob", {}), kind="mob")
        filter_list(black, "Blacklist de Monstros", self.mob_blacklist, self.mob_blacklist_names,
                    self.names.get("mob", {}), kind="mob")

        items = add_drawer("Itens W/B")
        drop_mode = tk.StringVar(value=self._drop_filter_mode)
        mode = row(items)
        label(mode, "Modo").pack(side="left")
        def set_drop_mode(value):
            drop_mode.set(value)
            self._drop_filter_mode = value
            update_filters()

        menu(mode, drop_mode, ("Todos", "Whitelist", "Blacklist"), set_drop_mode)
        white, black = split(items)
        filter_list(white, "Whitelist de Itens", self.drop_whitelist, self.drop_whitelist_names,
                    self.names.get("drop", {}), kind="item")
        filter_list(black, "Blacklist de Itens", self.drop_blacklist, self.drop_blacklist_names,
                    self.names.get("drop", {}), kind="item")
        tier1, tier3 = split(items)
        label(tier1, "Tier 1 · Prioridade máxima", purple).pack(fill="x")
        label(tier3, "Tier 3 · Ignorar (sem 0x0362)", purple).pack(fill="x")
        self._tier1_listbox = listbox(tier1, 2)
        self._tier1_listbox.insert(tk.END, *self.tier1_items)
        self._tier3_listbox = listbox(tier3, 2)
        self._tier3_listbox.insert(tk.END, *self.tier3_items)

        def _bind_tier_editor(col, lb, target_list):
            t_row = row(col)
            t_ent = entry(t_row, 12)
            def _t_add():
                val = t_ent.get().strip()
                if val and all(val.lower() != str(x).strip().lower() for x in target_list):
                    target_list.append(val)
                    lb.delete(0, tk.END)
                    lb.insert(tk.END, *target_list)
                    t_ent.delete(0, tk.END)
                    update_filters()
            def _t_rem():
                sel = lb.curselection()
                if sel and 0 <= sel[0] < len(target_list):
                    target_list.pop(sel[0])
                    lb.delete(0, tk.END)
                    lb.insert(tk.END, *target_list)
                    update_filters()
            t_ent._hud_submit = _t_add
            button(t_row, "+", _t_add)
            button(t_row, "-", _t_rem)

        _bind_tier_editor(tier1, self._tier1_listbox, self.tier1_items)
        _bind_tier_editor(tier3, self._tier3_listbox, self.tier3_items)
        keep_t1_var = tk.BooleanVar(value=bool(self.filters_config.get("keep_tier1_in_bag", True)))
        tk.Checkbutton(items, text="Manter Tier 1 fora da Kafra", variable=keep_t1_var,
                       bg=bg, fg=fg, activebackground=bg, activeforeground=fg, selectcolor=surface,
                       font=font, bd=0, highlightthickness=0, anchor="w", takefocus=False,
                       command=guard(lambda: (self._save_hud_setting("keep_tier1_in_bag", keep_t1_var.get()), update_filters()))).pack(fill="x")
        label(items, "Onde Farmar (Busca Reversa por Carta/Item)", purple).pack(fill="x")
        search(items)

        npcs = add_drawer("NPCs")
        label(npcs, "NPCs e Portais Próximos", purple).pack(fill="x")
        self._npc_listbox = listbox(npcs, 8, expand=True)
        self._npc_listbox.bind("<Double-Button-1>", guard(lambda _event: self._hud_interact()))
        button(row(npcs), "Ir / Interagir", self._hud_interact)

        summary = add_drawer("Resumo")
        self._hud_summary = label(summary, "", blue)
        self._hud_summary.pack(fill="x")
        label(summary, "Abates Agrupados", purple).pack(fill="x")
        self._hud_kills_list = listbox(summary, 5, expand=True)
        label(summary, "Itens Coletados Agrupados", purple).pack(fill="x")
        if VisualIconList is not None:
            def _sum_item_tier(name, target_tier):
                with self._session_items_lock:
                    ids_found = set(self._session_item_ids.get(name, ()))
                if not ids_found and self._grf_catalog_index is not None:
                    iid = self._grf_catalog_index.get_item_id_by_name(name)
                    if iid:
                        ids_found.add(iid)
                if ids_found and set_item_tier_in_store is not None:
                    for iid in ids_found:
                        self.item_tiers = set_item_tier_in_store(int(iid), target_tier, getattr(self, "item_tiers", None))
                    update_filters()
            self._hud_items_list = VisualIconList(
                summary, self._grf_catalog_index, kind="item", height=96,
                actions=[
                    ("-> T1", lambda nm: _sum_item_tier(nm, 1)),
                    ("-> T3", lambda nm: _sum_item_tier(nm, 3)),
                ],
                bg=bg, surface=surface, fg=fg, select_bg=blue,
            )
            self._hud_items_list.pack(fill="both", expand=True, pady=2)
        else:
            self._hud_items_list = listbox(summary, 5, expand=True)
            quick_filters(row(summary), self._hud_items_list, self.drop_whitelist, self.drop_blacklist,
                          on_add=set_drop_mode)

        settings = add_drawer("⚙", create_button=True)
        tk.Label(settings, text="Configurações", bg=bg, fg=fg,
                 font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        tabs = row(settings)
        scroll_wrap = tk.Frame(settings, bg=bg)
        scroll_wrap.pack(fill="both", expand=True, pady=(5, 0))
        settings_canvas = tk.Canvas(scroll_wrap, bg=bg, highlightthickness=0, bd=0)
        settings_scroll = tk.Scrollbar(scroll_wrap, orient="vertical", command=settings_canvas.yview)
        settings_canvas.configure(yscrollcommand=settings_scroll.set)
        settings_scroll.pack(side="right", fill="y")
        settings_canvas.pack(side="left", fill="both", expand=True)
        content = tk.Frame(settings_canvas, bg=bg)
        content_win = settings_canvas.create_window((0, 0), window=content, anchor="nw")

        def _sync_settings_scroll(_event=None):
            settings_canvas.configure(scrollregion=settings_canvas.bbox("all"))

        def _sync_settings_width(event):
            settings_canvas.itemconfigure(content_win, width=event.width)

        def _on_settings_wheel(event):
            if settings_canvas.winfo_ismapped():
                settings_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        content.bind("<Configure>", _sync_settings_scroll)
        settings_canvas.bind("<Configure>", _sync_settings_width)
        settings_canvas.bind("<MouseWheel>", _on_settings_wheel)
        content.bind("<MouseWheel>", _on_settings_wheel)
        pages = {}
        tab_buttons = {}

        def show_category(title):
            self._cancel_hud_binding()
            for name, page in pages.items():
                page.pack_forget()
                tab_buttons[name].configure(bg=purple if title == name else surface)
            pages[title].pack(fill="both", expand=True)
            settings_canvas.yview_moveto(0.0)

        for title in ("Execução", "Sobrevivência", "Visuais", "Atalhos", "Kafra"):
            pages[title] = tk.Frame(content, bg=bg)
            tab_buttons[title] = button(tabs, title, lambda name=title: show_category(name))

        check_style = dict(bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                           selectcolor=surface, font=font, bd=0, highlightthickness=0,
                           anchor="w", takefocus=False)

        def check(parent, text, variable, action=None, help_text=None):
            r_c = row(parent)
            tk.Checkbutton(r_c, text=text, variable=variable, command=guard(action) if action else None,
                           **check_style).pack(side="left", fill="x", expand=True)
            if help_text:
                help_icon(r_c, help_text)

        execution = pages["Execução"]
        label(execution, "Use Iniciar Bot (Espaço) para ativar o ciclo unificado (Loot → Combate → Patrulha).", purple).pack(fill="x", pady=(2, 6))
        self._combat_enabled_var = tk.BooleanVar(value=bool(self.filters_config.get("bot_combat_enabled", True)))
        self._loot_enabled_var = tk.BooleanVar(value=bool(self.filters_config.get("bot_loot_enabled", True)))
        check(execution, "Combate ativo", self._combat_enabled_var, self._on_toggle_combat_setting,
              "Habilita ou desabilita o ataque automático a monstros no ciclo unificado.")
        check(execution, "Coleta (Loot) ativa", self._loot_enabled_var, self._on_toggle_loot_setting,
              "Habilita ou desabilita a coleta automática de itens no ciclo unificado.")
        self._hud_pause_var = tk.BooleanVar(value=self.filters_config["hud_pause_on_drawer"])
        check(execution, "Pausar ao abrir uma gaveta", self._hud_pause_var, self._save_hud_pause,
              "Retoma ao fechar se a execução estava em Play.")
        check(execution, "Ignorar lixo com peso acima de 60%", self._ignore_tier3_over_60)
        button(row(execution), "Minimizar para bandeja", self._minimize_hud)
        self._hud_tray_status = label(execution, "", purple)
        self._hud_tray_status.pack(fill="x")

        traffic_log = getattr(self.feed, "traffic_log", None)
        self._hud_tcp_log_check = None
        if traffic_log is not None:
            self._hud_tcp_log_check = tk.BooleanVar(value=False)
            self._hud_tcp_log_status = tk.StringVar(value="Captura desligada")
            check(execution, "Registrar todo o tráfego TCP do jogo", self._hud_tcp_log_check,
                  lambda: traffic_log.set_enabled(self._hud_tcp_log_check.get()))
            tk.Label(execution, textvariable=self._hud_tcp_log_status, bg=bg, fg=fg,
                     font=font, anchor="w", justify="left", wraplength=378).pack(fill="x", padx=6)
            self._hud_tcp_log_last_status = None

        kafra = pages["Kafra"]
        auto_store = tk.BooleanVar(value=self.filters_config["auto_store_kafra"])

        def toggle_kafra():
            self._kafra_capacity_latched = False
            self._kafra_block = None
            self._save_hud_setting("auto_store_kafra", auto_store.get())

        check(kafra, "Auto-Guardar na Kafra por peso ou slots", auto_store, toggle_kafra)
        for key, title, mask in (
            ("kafra_trigger_weight_pct", "Peso %", ""),
            ("kafra_trigger_slots", "Limite de slots", ""),
            ("kafra_storage_number", "Armazém (1, 2 ou 3)", ""),
            ("kafra_pin", "Senha Kafra (PIN)", "•"),
            ("keep_in_bag", "Manter na Mochila", ""),
        ):
            line = row(kafra)
            label(line, title).pack(side="left")
            value = self.filters_config[key]
            field = tk.Entry(line, width=26, show=mask, bg=surface, fg=fg,
                             insertbackground=fg, relief="flat", font=font)
            field.insert(0, ", ".join(value) if isinstance(value, list) else str(value))
            field.pack(side="right", fill="x", expand=True, padx=(8, 0))
            self._bind_hud_entry(field, surface)
            field._hud_finish = guard(lambda name=key, entry=field: self._save_kafra_field(name, entry))
        button(row(kafra), "Ir p/ Kafra Agora", self._request_kafra_storage)

        survival = pages["Sobrevivência"]
        for key, title in (
            ("survival_enabled", "Auto-Fugir e Sentar"),
            ("survival_auto_respawn", "Auto-Ressuscitar e Voltar ao Farm"),
        ):
            enabled = tk.BooleanVar(value=self.filters_config[key])
            check(survival, title, enabled,
                  lambda name=key, value=enabled: self._save_hud_setting(name, value.get()))

        fields = {}

        @guard
        def save_survival_numbers(_event=None):
            for key, _, _, minimum, maximum in SURVIVAL_NUMBERS:
                field = fields[key]
                try:
                    value = int(field.get())
                except (tk.TclError, ValueError):
                    value = self.filters_config[key]
                self.filters_config[key] = min(maximum, max(minimum, value))
            self.filters_config["survival_resume_pct"] = max(
                self.filters_config["survival_hp_pct"], self.filters_config["survival_resume_pct"])
            for key, field in fields.items():
                value = str(self.filters_config[key])
                if field.get() != value:
                    field.set(value)
            save_filters_config(self.filters_config)

        for key, title, _, minimum, maximum in SURVIVAL_NUMBERS:
            options = row(survival)
            label(options, title).pack(side="left")
            fields[key] = tk.StringVar(value=str(self.filters_config[key]))
            spin = tk.Spinbox(options, from_=minimum, to=maximum, width=4,
                              textvariable=fields[key], command=save_survival_numbers,
                              bg=surface, fg=fg, insertbackground=fg, relief="flat", font=font)
            spin.pack(side="right")
            self._bind_hud_entry(spin, surface)
            spin._hud_finish = save_survival_numbers

        visuals = pages["Visuais"]
        cam_row = row(visuals)
        button(cam_row, "Reconectar Câmera RAM 3D", self._recalibrate_camera_ram)
        self._hud_camera_mode_var = tk.StringVar(value="Câmera: Aguardando Ragexe.exe")
        tk.Label(visuals, textvariable=self._hud_camera_mode_var, bg=bg, fg="#94a3b8",
                 font=font, anchor="w").pack(fill="x", padx=6, pady=(2, 4))
        overlay = tk.BooleanVar(value=self._overlay_visible)
        check(visuals, "Mostrar marcações no jogo", overlay,
              lambda: self._set_hud_overlay(overlay.get()),
              "Controla as marcações e rotas sobre o mapa. O Top Dock continua visível.")
        check(visuals, "Rotas e waypoints", self._show_routes,
              lambda: self._save_hud_setting("hud_show_routes", self._show_routes.get()),
              "Mostra as rotas calculadas e o alvo direto do Farm.")
        for title, variable in (("Mobs", self._show_mobs), ("Drops", self._show_drops),
                                ("NPCs", self._show_npcs), ("Portais", self._show_warps),
                                ("Players", self._show_players)):
            check(visuals, title, variable)
        label(visuals, "Drops no Chão (Metadados e Raridade)", "#cbd5e1").pack(fill="x", padx=4, pady=(6, 2))
        for title, key, attr in (
            ("Nome do Item", "show_item_name", "_show_item_name"),
            ("Valor em Zeny", "show_item_zeny", "_show_item_zeny"),
            ("Chance de Drop (%)", "show_item_drop_rate", "_show_item_drop_rate"),
            ("Tier / Raridade", "show_item_tier", "_show_item_tier"),
            ("Cor por Raridade", "color_item_by_rarity", "_color_item_by_rarity"),
        ):
            var = getattr(self, attr, None)
            if var is None:
                var = tk.BooleanVar(value=bool(self.filters_config.get(key, True)))
                setattr(self, attr, var)
            check(visuals, title, var,
                  lambda k=key, v=var: self._save_hud_setting(k, bool(v.get())))

        shortcuts = pages["Atalhos"]
        tk.Label(shortcuts, text="Clique no atalho que quer trocar e pressione uma tecla. "
                                "O jogo também recebe a tecla.",
                 bg=bg, fg="#aab1c6", justify="left", wraplength=380,
                 anchor="w", font=font).pack(fill="x", pady=(0, 4))
        keys = tk.Frame(shortcuts, bg=bg)
        keys.pack(fill="x")
        keys.columnconfigure(0, weight=1)
        self._hud_binding_labels = {}
        for idx, (action, (title, _)) in enumerate(HUD_BINDINGS.items()):
            label(keys, title).grid(row=idx, column=0, sticky="w", pady=1)
            value = tk.StringVar(value=HUD_KEY_NAMES[self._hud_hotkeys[action]])
            self._hud_binding_labels[action] = value
            tk.Button(keys, textvariable=value, **button_style, width=14, takefocus=False,
                      command=guard(lambda name=action: self._begin_hud_binding(name))).grid(
                          row=idx, column=1, sticky="e", pady=1)
        self._hud_binding_status = label(shortcuts, "", purple)
        self._hud_binding_status.pack(fill="x", pady=(3, 0))
        show_category("Execução")

        update_filters()
        dock.update_idletasks()
        self._hud_dock_width = strip.winfo_reqwidth()
        dock.geometry(f"{self._hud_dock_width}x30")
        self._update_hud()

    @staticmethod
    def _set_hud_list(widget, rows):
        previous = getattr(widget, "_hud_rows", ())
        rows = tuple(rows)
        if previous == rows:
            return
        indices = widget.curselection()
        selected = previous[indices[0]][0] if indices else None
        scroll = widget.yview()[0]
        widget.delete(0, tk.END)
        if rows:
            widget.insert(tk.END, *(item[1] for item in rows))
        for idx, item in enumerate(rows):
            if item[0] == selected:
                widget.selection_set(idx)
                break
        widget.yview_moveto(scroll)
        widget._hud_rows = rows

    def _toggle_hud_drawer(self, title):
        if title == "Mapas":
            self._resume_hud_automation()
        active = self._hud_active_drawer
        self._close_hud_drawer(restore_focus=title == active or title == "⚙", hide_window=title == active)
        if title == active:
            return
        self._hud_active_drawer = title
        self._hud_drawer_walk_since = None
        self._hud_drawer_frames[title].pack(fill="both", expand=True)
        self._hud_drawer_paused = title != "Mapas" and self._hud_pause_var.get()
        self._sync_hud_windows(self.current_viewport, True)
        self._refresh_hud_drawer(time.monotonic())

    def _close_hud_drawer(self, restore_focus=True, *, hide_window=True):
        if self._hud_active_drawer is None:
            return
        had_focus = restore_focus and self._is_hud_foreground()
        self._finish_hud_edit()
        self._dismiss_hud_choice()
        for child in self._hud_drawer_body.pack_slaves():
            child.pack_forget()
        if hide_window:
            self._hide_hud_window(self._hud_drawer)
        self._cancel_hud_binding()
        self._hud_active_drawer = None
        self._hud_drawer_paused = False
        self._hud_drawer_walk_since = None
        if had_focus:
            self._focus_hud_game()

    def _hide_hud_tooltip(self):
        win = getattr(self, "_hud_tooltip_win", None)
        if win is not None:
            try:
                win.destroy()
            except Exception:
                pass
            self._hud_tooltip_win = None

    def _toggle_hud_submenu(self, title):
        self._hide_hud_tooltip()
        active = self._hud_active_submenu
        self._close_hud_submenu(hide_window=title == active)
        if title == active:
            return
        if self._hud_active_drawer:
            self._close_hud_drawer()
        self._hud_active_submenu = title
        self._hud_submenu_pos = None
        for child in self._hud_submenu_body.pack_slaves():
            child.pack_forget()
        self._hud_submenu_frames[title].pack(fill="both", expand=True)
        self._hud_submenu.update_idletasks()
        self._sync_hud_windows(self.current_viewport, True)

    def _close_hud_submenu(self, *, hide_window=True):
        self._hide_hud_tooltip()
        if self._hud_active_submenu is None:
            return
        for child in self._hud_submenu_body.pack_slaves():
            child.pack_forget()
        if hide_window and self._hud_submenu is not None:
            self._hide_hud_window(self._hud_submenu)
        self._hud_active_submenu = None
        self._hud_submenu_pos = None

    def _clamp_hud_pos(self, x, y, width, height):
        max_x = max(0, (self._screen_w or 1920) - max(40, width))
        max_y = max(0, (self._screen_h or 1080) - max(30, height))
        return max(0, min(int(x), max_x)), max(0, min(int(y), max_y))

    def _begin_hud_drag(self, event, kind):
        self._mark_hud_control_click()
        window_map = {"panel": self._hud_panel, "drawer": self._hud_drawer, "submenu": self._hud_submenu}
        win = window_map.get(kind)
        if not win:
            return
        layout = getattr(win, "_hud_layout", None)
        if layout:
            ox, oy = layout[0], layout[1]
        else:
            ox, oy = win.winfo_rootx(), win.winfo_rooty()
        self._hud_dragging = True
        self._hud_drag_state = (kind, event.x_root, event.y_root, ox, oy)

    def _drag_hud(self, event, kind):
        state = self._hud_drag_state
        if not state or state[0] != kind:
            return
        _, sx0, sy0, ox, oy = state
        nx, ny = ox + (event.x_root - sx0), oy + (event.y_root - sy0)
        window_map = {"panel": self._hud_panel, "drawer": self._hud_drawer, "submenu": self._hud_submenu}
        win = window_map.get(kind)
        if not win:
            return
        layout = getattr(win, "_hud_layout", None)
        w = layout[2] if layout else max(120, win.winfo_width())
        h = layout[3] if layout else max(30, win.winfo_height())
        cx, cy = self._clamp_hud_pos(nx, ny, w, h)
        if kind == "panel":
            self._hud_pos = (cx, cy)
            self._hud_submenu_pos = None
        elif kind == "drawer":
            self._hud_drawer_pos = (cx, cy)
        elif kind == "submenu":
            self._hud_submenu_pos = (cx, cy)
        self._mark_hud_control_click()
        self._sync_hud_windows(self.current_viewport, True)

    def _end_hud_drag(self, _event, kind):
        if self._hud_dragging and kind == "panel" and self._hud_pos and None not in self._hud_pos:
            self.filters_config["hud_x"] = int(self._hud_pos[0])
            self.filters_config["hud_y"] = int(self._hud_pos[1])
            save_filters_config(self.filters_config)
        self._hud_dragging = False
        self._hud_drag_state = None
        self._mark_hud_control_click()
        self._focus_hud_game()

    @staticmethod
    def _show_hud_world_map(current, target):
        current.pack_forget()
        target.pack(fill="both", expand=True)

    def _dismiss_hud_choice(self):
        if self._hud_choice is not None:
            self._hud_choice.destroy()
            self._hud_choice = None
            self._hud_choice_button = None

    def _on_hud_control_click(self, event):
        widget = event.widget
        if isinstance(widget, (tk.Button, tk.Checkbutton, tk.Radiobutton)):
            self._mark_hud_control_click()
        if isinstance(widget, (tk.Entry, tk.Spinbox)):
            return
        if isinstance(widget, (tk.Button, tk.Checkbutton, tk.Radiobutton)):
            self._finish_hud_edit()
        if self._hud_choice is None or widget is self._hud_choice_button:
            return
        while widget is not None and widget is not self._hud_choice:
            widget = getattr(widget, "master", None)
        if widget is None:
            self._dismiss_hud_choice()

    def _on_hud_control_release(self, event):
        if isinstance(event.widget, (tk.Button, tk.Checkbutton, tk.Radiobutton)):
            self._mark_hud_control_click()
            self._focus_hud_game()

    def _mark_hud_control_click(self):
        now = time.monotonic()
        start, end = self._hud_click_grace
        self._hud_click_grace = (start if now <= end else now, now + 0.300)

    def _bind_hud_entry(self, field, color):
        field.configure(highlightthickness=1, highlightbackground=color, takefocus=False)
        field._hud_border = color
        guard = self._guard_hud_callback

        def begin_edit(event):
            if self._hud_edit is field:
                return None
            if isinstance(field, tk.Spinbox) and field.identify(event.x, event.y) in ("buttonup", "buttondown"):
                return None
            self._finish_hud_edit()
            self._dismiss_hud_choice()
            frame = field.winfo_toplevel()
            hwnd = getattr(frame, "_hud_hwnd", None)
            if hwnd:
                self._set_hud_edit_activation(hwnd, True)
                u32.SetForegroundWindow(hwnd)
            self._hud_edit_window = hwnd
            self._hud_edit = field
            field.configure(highlightbackground="#8b5cf6")
            field.focus_force()
            return None

        def finish_edit(event):
            self._finish_hud_edit()
            if event.keysym == "Escape":
                self._close_hud_drawer()
            elif submit := getattr(field, "_hud_submit", None):
                submit()
            self._focus_hud_game()
            return "break"

        def select_all(_event):
            field.selection_range(0, tk.END)
            return "break"

        field.bind("<Button-1>", guard(begin_edit))
        field.bind("<Return>", guard(finish_edit))
        field.bind("<KP_Enter>", guard(finish_edit))
        field.bind("<Escape>", guard(finish_edit))
        field.bind("<Control-a>", guard(select_all))

    @staticmethod
    def _set_hud_edit_activation(hwnd, enabled):
        old_style = u32.GetWindowLongW(hwnd, -20)
        style = old_style & ~0x08000000 if enabled else old_style | 0x08000000  # WS_EX_NOACTIVATE
        if old_style != style:
            u32.SetWindowLongW(hwnd, -20, style)

    def _finish_hud_edit(self):
        field, hwnd = self._hud_edit, self._hud_edit_window
        if field is None:
            return
        self._hud_edit = self._hud_edit_window = None
        self._hud_pressed_keys = None
        if hwnd and u32.IsWindow(hwnd):
            self._set_hud_edit_activation(hwnd, False)
        try:
            field.configure(highlightbackground=field._hud_border)
            if finish := getattr(field, "_hud_finish", None):
                finish()
        except (tk.TclError, ValueError):
            pass
        except Exception:
            log_overlay_exception("HUD")

    def _save_hud_setting(self, key, value):
        self.filters_config[key] = value
        save_filters_config(self.filters_config)

    def _set_kafra_pin_debug(self, enabled):
        self._save_hud_setting("kafra_pin_debug", enabled)
        self._pin_debug_scan = None
        self._pin_debug_logged = None
        self._pin_debug_last_complete = None
        self._pin_probe_status = None
        self._pin_overlay_check_at = 0.0
        if self._kafra_cycle is not None:
            self._kafra_cycle.pop("pin_debug_aim", None)

    def _set_hud_overlay(self, visible):
        self._overlay_visible = visible
        self._save_hud_setting("hud_overlay_visible", visible)

    def _hud_can_run(self):
        return (self._automation_running and not self._hud_drawer_paused
                and self._hud_binding_action is None and self._hud_edit is None)

    def _set_hud_running(self, running):
        self._automation_running = bool(running)
        relay = getattr(self, "_packet_relay", None)
        if relay is not None and hasattr(relay, "set_bot_paused"):
            try:
                relay.set_bot_paused(not self._automation_running)
            except Exception:
                pass
        if running:
            self._hud_drawer_paused = False
            self._finish_hud_edit()
            self._hud_binding_action = None
            if not (
                self.travel_plan or self._city_travel_state or self._kafra_cycle
                or self.nav_goal or self.patrol_target_route
            ):
                self.auto_patrol = True
                if hasattr(self, "_combat_enabled_var"):
                    self.auto_farm = bool(self._combat_enabled_var.get())
                else:
                    self.auto_farm = bool(self.filters_config.get("bot_combat_enabled", True))
                if hasattr(self, "_loot_enabled_var"):
                    self.auto_loot = bool(self._loot_enabled_var.get())
                else:
                    self.auto_loot = bool(self.filters_config.get("bot_loot_enabled", True))
                self.auto_patrol_enabled = True
                self.auto_farm_enabled = bool(self.auto_farm)
                self.auto_loot_enabled = bool(self.auto_loot)
                if not self.farm_map:
                    self.farm_map = getattr(getattr(self.feed, "world", None), "map", None) or getattr(self, "current_map", None)
        else:
            self.auto_patrol = False
            self.auto_patrol_enabled = False
            self.auto_farm_enabled = False
            self.auto_loot_enabled = False
        self._update_hud_play()
        self._sync_net_farm_controller()

    def _on_toggle_combat_setting(self):
        enabled = bool(self._combat_enabled_var.get())
        self.auto_farm = enabled
        self._save_hud_setting("bot_combat_enabled", enabled)
        if not enabled:
            self._finish_farm_lock("Combate desativado")
            self.locked_combat_mob_gid = None
            if hasattr(getattr(self.feed, "world", None), "locked_combat_mob_gid"):
                self.feed.world.locked_combat_mob_gid = None
        if getattr(self, "_net_farm_controller", None) is not None:
            self._net_farm_controller.set_options(combat_enabled=enabled)
        print(f"[Config] Combate ativo: {'ON' if enabled else 'OFF'}", flush=True)

    def _on_toggle_loot_setting(self):
        enabled = bool(self._loot_enabled_var.get())
        self.auto_loot = enabled
        self._save_hud_setting("bot_loot_enabled", enabled)
        if not enabled:
            self._locked_drop_gid = None
        if getattr(self, "_net_farm_controller", None) is not None:
            self._net_farm_controller.set_options(loot_enabled=enabled)
        print(f"[Config] Coleta (Loot) ativa: {'ON' if enabled else 'OFF'}", flush=True)

    def _current_hud_bot_mode(self):
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            m = getattr(ctrl, "mode", None)
            m_str = getattr(m, "value", m)
            if m_str in ("FARM", "IDLE", "KAFRA", "GOTO"):
                return m_str
            if m_str == "NAVIGATING":
                return "GOTO"
            if m_str == "PAUSED":
                return "IDLE"
        if getattr(self, "_kafra_requested", False) or self._kafra_cycle is not None:
            return "KAFRA"
        if getattr(self, "_minimap_goal", None) is not None:
            return "GOTO"
        return "FARM" if self._automation_running else "IDLE"

    def _update_hud_play(self):
        mode = self._current_hud_bot_mode()
        self._hud_bot_mode = mode
        styles = {
            "FARM": ("#16a34a" if mode == "FARM" else "#1f2937", "#ffffff" if mode == "FARM" else "#cbd5e1"),
            "KAFRA": ("#0284c7" if mode == "KAFRA" else "#1f2937", "#ffffff" if mode == "KAFRA" else "#cbd5e1"),
            "IDLE": ("#6d28d9" if mode == "IDLE" else "#1f2937", "#ffffff" if mode == "IDLE" else "#cbd5e1"),
        }
        if getattr(self, "_hud_play_display", None) != mode:
            if hasattr(self, "_hud_farm_btn"):
                self._hud_farm_btn.configure(bg=styles["FARM"][0], fg=styles["FARM"][1])
            if hasattr(self, "_hud_kafra_btn"):
                self._hud_kafra_btn.configure(bg=styles["KAFRA"][0], fg=styles["KAFRA"][1])
            if hasattr(self, "_hud_pause_btn"):
                self._hud_pause_btn.configure(bg=styles["IDLE"][0], fg=styles["IDLE"][1])
            self._hud_play_display = mode

    def _on_hud_mode_farm(self):
        if self._current_hud_bot_mode() == "FARM":
            self._on_hud_mode_pause()
            return
        self._close_hud_drawer()
        self._kafra_requested = False
        self._kafra_cycle = None
        self._minimap_goal = None
        self.manual_nav_goal = None
        self.nav_goal = None
        self._travel_goal_pending = None
        self.auto_farm = True
        self._hud_bot_mode = "FARM"
        self._resume_hud_automation()
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            ctrl.set_mode("FARM")
        self._update_hud_play()

    def _on_hud_mode_kafra(self):
        ctrl = getattr(self, "_net_farm_controller", None)
        in_kafra = (
            (ctrl is not None and getattr(ctrl, "mode", None) == "KAFRA")
            or getattr(self, "_kafra_requested", False)
            or self._kafra_cycle is not None
        )
        if in_kafra:
            self._kafra_requested = False
            self._kafra_cycle = None
            self._hud_bot_mode = "IDLE"
            if ctrl is not None:
                ctrl.set_mode("IDLE")
            self._update_hud_play()
            return
        self._minimap_goal = None
        self.manual_nav_goal = None
        self.nav_goal = None
        self._travel_goal_pending = None
        self._hud_bot_mode = "KAFRA"
        self._request_kafra_storage()
        if not self._automation_running:
            self._set_hud_running(True)
        else:
            self._sync_net_farm_controller()
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            ctrl.trigger_kafra_storage(return_to_farm=False)
        self._update_hud_play()

    def _on_hud_mode_pause(self):
        self._kafra_requested = False
        self._kafra_cycle = None
        self._minimap_goal = None
        self.manual_nav_goal = None
        self.nav_goal = None
        self._travel_goal_pending = None
        self._hud_bot_mode = "IDLE"
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            ctrl.set_mode("IDLE")
        self._set_hud_running(False)
        self._update_hud_play()

    def _toggle_hud_run(self):
        if self._current_hud_bot_mode() == "PAUSED" or self._hud_drawer_paused or self._hud_edit is not None:
            self._on_hud_mode_farm()
        else:
            self._on_hud_mode_pause()

    def _toggle_hide_game(self):
        hwnd = self.get_game_hwnd()
        if not hwnd or not u32.IsWindow(hwnd):
            return
        root_hwnd = u32.GetAncestor(hwnd, 2) or hwnd
        self._game_hidden = not bool(getattr(self, "_game_hidden", False))
        # SW_HIDE = 0, SW_SHOW = 5
        u32.ShowWindow(root_hwnd, 0 if self._game_hidden else 5)
        if self._game_hidden:
            self._position_render_window(None)
            self.canvas_pool.hide_all()
        else:
            try:
                u32.SetForegroundWindow(root_hwnd)
            except Exception:
                pass
        if hasattr(self, "_hud_hide_game_btn"):
            self._hud_hide_game_btn.configure(
                text="Mostrar Jogo" if self._game_hidden else "Ocultar Jogo",
                bg="#475569" if self._game_hidden else "#1f2937",
                fg="#ffffff" if self._game_hidden else "#cbd5e1",
            )

    def _load_hud_hotkeys(self):
        defaults = {action: key for action, (_, key) in HUD_BINDINGS.items()}
        saved = self.filters_config.get("hud_hotkeys")
        if not isinstance(saved, dict):
            return defaults
        bindings = {action: saved.get(action, key) for action, key in defaults.items()}
        if any(type(key) is not int or key not in HUD_KEY_NAMES for key in bindings.values()):
            return defaults
        return bindings if len(set(bindings.values())) == len(bindings) else defaults

    def _begin_hud_binding(self, action):
        self._hud_binding_action = action
        self._hud_pressed_keys = None
        self._hud_binding_status.configure(text="Pressione a nova tecla. Esc cancela.")

    def _cancel_hud_binding(self):
        self._hud_binding_action = None
        self._hud_binding_status.configure(text="")

    def _finish_hud_binding(self, action, key):
        conflict = next((name for name, code in self._hud_hotkeys.items() if code == key and name != action), None)
        if conflict is not None:
            self._hud_binding_status.configure(text=f"{HUD_KEY_NAMES[key]} já está em uso. Escolha outra tecla.")
            return
        self._hud_hotkeys[action] = key
        self._hud_binding_labels[action].set(HUD_KEY_NAMES[key])
        self._cancel_hud_binding()
        self._save_hud_setting("hud_hotkeys", self._hud_hotkeys)

    def _manual_mouse_button_pressed(self):
        if self._click_in_progress or self._is_hud_foreground() or not self._is_game_focused():
            return False
        pt = wintypes.POINT()
        if u32.GetCursorPos(ctypes.byref(pt)):
            if self._is_point_in_hud(pt.x, pt.y, margin=0):
                return False
            viewport = self.current_viewport
            if viewport:
                left, top, width, height = viewport
                if not (left <= pt.x < left + width and top <= pt.y < top + height):
                    return False
        return any(u32.GetAsyncKeyState(key) & 0x8000 for key in (0x01, 0x02, 0x04))

    def _record_hud_click(self, sx, sy, left_button, clicked_at, fg):
        pin_cycle = getattr(self, "_pin_click_probe", None) or self._kafra_cycle
        pin_seq = (pin_cycle.get("pin_seq") or pin_cycle.get("pin_rescan")) if pin_cycle else None
        if pin_seq and left_button and self._is_game_focused(fg):
            pending = pin_seq.get("pending")
            press = pending[0] if pending else pin_seq.get("automatic_press")
            bot_press = press.get("bot_press") if press else None
            if bot_press is None or not (0 <= clicked_at - bot_press[0] <= 0.15
                                         and math.dist((sx, sy), bot_press[1]) <= 3):
                pin_seq["physical_click_at"] = clicked_at
        if self._hud_active_submenu and self._is_game_focused(fg) and not self._is_point_in_hud(sx, sy, margin=0):
            self.root.after(0, self._close_hud_submenu)
        if (not self._hud_render_foreground or self._click_in_progress
                or not (self._automation_running or self._hud_edit is not None or self._hud_choice is not None)):
            return
        if self._is_hud_foreground(fg) or not self._is_game_focused(fg) or not self._is_game_focused():
            return
        viewport = self.current_viewport
        if not viewport:
            return
        v_left, v_top, v_width, v_height = viewport
        if not (v_left <= sx < v_left + v_width and v_top <= sy < v_top + v_height):
            return
        start, end = self._hud_click_grace
        if start <= clicked_at <= end:
            return
        if self._is_point_in_hud(sx, sy, margin=0):
            return
        for hud in (self._hud_panel, self._hud_drawer, self._hud_submenu):
            if layout := getattr(hud, "_hud_layout", None):
                left, top, width, height, visible = layout
                if visible and left <= sx < left + width and top <= sy < top + height:
                    return
        self._hud_manual_clicks.append((sx, sy, left_button, clicked_at, fg))

    def _poll_hud_input(self):
        viewport = self.current_viewport
        while self._hud_manual_clicks:
            sx, sy, left_button, clicked_at, click_fg = self._hud_manual_clicks.popleft()
            if self._click_in_progress:
                continue
            start, end = self._hud_click_grace
            if left_button and start <= clicked_at <= end:
                continue
            if (viewport and not self._is_hud_foreground(click_fg) and not self._is_hud_foreground()
                    and self._is_game_focused(click_fg) and self._is_game_focused()):
                left, top, width, height = viewport
                if (left <= sx < left + width and top <= sy < top + height
                        and not self._is_point_in_hud(sx, sy, margin=0)):
                    self._finish_hud_edit()
                    self._dismiss_hud_choice()
                    self._close_hud_submenu()
                    if self._automation_running and self.filters_config.get("hud_pause_on_click", False):
                        self._set_hud_running(False)
                        print("[Automação] Pausada por clique manual. Use Play para retomar.", flush=True)
                    self._hud_manual_clicks.clear()
                    break

        if self._hud_edit is not None:
            return
        fg = u32.GetForegroundWindow() or 0
        if not (self._is_game_focused(fg) or self._is_hud_foreground(fg)):
            self._hud_pressed_keys = None
            self._patrol_space_was_down = False
            return
        if getattr(self, "_patrol_ab_recording", None) in ("A", "B") and self._is_game_focused(fg):
            space_down = bool(self.user32.GetAsyncKeyState(0x20) & 0x8000)
            if space_down and not self._patrol_space_was_down:
                now_sp = time.monotonic()
                if (now_sp - self._patrol_space_last_ts) <= 0.45:
                    self._patrol_space_last_ts = 0.0
                    w_obj = getattr(self.feed, "world", None)
                    if w_obj is not None and w_obj.player is not None:
                        cx, cy = map(round, w_obj.player.cell())
                        which = self._patrol_ab_recording
                        if which == "A":
                            self._patrol_ax_var.set(str(cx))
                            self._patrol_ay_var.set(str(cy))
                            self.filters_config["patrol_ab_point_a"] = [cx, cy]
                            self._patrol_ab_recording = "B"
                            self._patrol_ab_status_var.set(f"Ponto A salvo ({cx}, {cy})! Vá ao Ponto B e pressione Espaço 2x.")
                        else:
                            self._patrol_bx_var.set(str(cx))
                            self._patrol_by_var.set(str(cy))
                            self.filters_config["patrol_ab_point_b"] = [cx, cy]
                            self._patrol_ab_recording = None
                            self._patrol_ab_status_var.set(f"Pontos A e B gravados! B=({cx}, {cy}).")
                            self._sync_net_farm_controller()
                else:
                    self._patrol_space_last_ts = now_sp
            self._patrol_space_was_down = space_down
        action = self._hud_binding_action
        keys = HUD_KEY_NAMES if action else self._hud_hotkeys.values()
        pressed = {key for key in (*keys, 0x1B)
                   if self.user32.GetAsyncKeyState(key) & 0x8000}
        new_keys = pressed - self._hud_pressed_keys if self._hud_pressed_keys is not None else set()
        self._hud_pressed_keys = pressed
        if action:
            if 0x1B in new_keys:
                self._cancel_hud_binding()
            elif candidate := new_keys.intersection(HUD_KEY_NAMES):
                self._finish_hud_binding(action, min(candidate))
            return

        settings = self._hud_hotkeys
        if 0x1B in new_keys or settings["drawer"] in new_keys:
            if self._hud_active_submenu:
                self._close_hud_submenu()
            if self._hud_active_drawer:
                self._close_hud_drawer()
            elif settings["drawer"] in new_keys and not self._hud_panel_visible:
                self._restore_hud()

        if self._is_hud_foreground():
            return
        if settings["play"] in new_keys:
            self._toggle_hud_run()
        if settings["loot"] in new_keys or settings["loot_alt"] in new_keys:
            self._toggle_auto_loot()
        if settings["farm"] in new_keys:
            self._toggle_auto_farm()
        if settings["patrol"] in new_keys:
            self._toggle_auto_patrol()

    def _save_hud_pause(self):
        enabled = self._hud_pause_var.get()
        self.filters_config["hud_pause_on_drawer"] = enabled
        self._hud_drawer_paused = bool(self._hud_active_drawer and enabled)
        save_filters_config(self.filters_config)

    def _focus_hud_game(self):
        if self._hud_edit is not None:
            return
        hwnd = self.get_game_hwnd(None)
        if hwnd:
            _, root_hwnd, _ = self._remember_game_window(hwnd)
            if u32.GetForegroundWindow() != root_hwnd:
                u32.SetForegroundWindow(root_hwnd)
        return hwnd

    def _show_hud_window(self, window, x, y, width=0, height=0, *, restack=True, move=True):
        opening = not window.winfo_ismapped()
        if opening:
            window.state("normal")
            window.update_idletasks()
        hwnd = u32.GetAncestor(window.winfo_id(), 2)
        if not hwnd:
            return False
        ws_ex_toolwindow, ws_ex_appwindow = 0x80, 0x40000
        previous_style = u32.GetWindowLongW(hwnd, -20)
        style = (previous_style | ws_ex_toolwindow) & ~ws_ex_appwindow
        if hwnd != self._hud_edit_window:
            style |= 0x08000000
        flags = 0x0210  # SWP_NOOWNERZORDER | SWP_NOACTIVATE
        if opening:
            flags |= 0x0040  # SWP_SHOWWINDOW
        if not (width and height):
            flags |= 0x0001  # SWP_NOSIZE
        if not move:
            flags |= 0x0002  # SWP_NOMOVE
        if not restack:
            flags |= 0x0004  # SWP_NOZORDER
        if style != previous_style:
            u32.SetWindowLongW(hwnd, -20, style)
            flags |= 0x0020  # SWP_FRAMECHANGED
        if not u32.SetWindowPos(hwnd, wintypes.HWND(-1), x, y, width, height, flags):
            return False
        window._hud_hwnd = hwnd
        return True

    @staticmethod
    def _hide_hud_window(window):
        try:
            window.attributes("-topmost", False)
        except tk.TclError:
            pass
        hwnd = getattr(window, "_hud_hwnd", None)
        if hwnd:
            try:
                u32.SetWindowPos(hwnd, wintypes.HWND(-2), 0, 0, 0, 0, 0x0013)  # HWND_NOTOPMOST
            except Exception:
                pass
        previous = getattr(window, "_hud_layout", None)
        if previous is not None and not previous[4]:
            return
        if window.winfo_ismapped():
            window.withdraw()
        if previous is not None:
            window._hud_layout = (*previous[:4], False)

    def _hide_overlapping_hud_windows(self, rect) -> bool:
        r_left, r_top, r_right, r_bottom = rect
        hid_any = False
        for hud in (self._hud_panel, self._hud_submenu, self._hud_drawer):
            try:
                if hud and hud.winfo_viewable():
                    hx, hy = hud.winfo_rootx(), hud.winfo_rooty()
                    hw, hh = hud.winfo_width(), hud.winfo_height()
                    if hx < r_right and hx + hw > r_left and hy < r_bottom and hy + hh > r_top:
                        self._hide_hud_window(hud)
                        hid_any = True
            except tk.TclError:
                pass
        if hid_any:
            try:
                self.root.update_idletasks()
            except tk.TclError:
                pass
        return hid_any

    def _sync_hud_windows(self, viewport, foreground, game_hwnd=None):
        if not self._hud_panel:
            return
        if self._hud_tcp_log_check is not None:
            traffic_log = self.feed.traffic_log
            status = traffic_log.enabled, traffic_log.path, traffic_log.error, traffic_log.dropped
            if status != self._hud_tcp_log_last_status:
                self._hud_tcp_log_last_status = status
                enabled, path, error, dropped = status
                self._hud_tcp_log_check.set(enabled)
                if error:
                    message = "Falha ao gravar o log TCP. Consulte o log da sessão."
                elif path:
                    message = f"{'Gravando' if enabled else 'Captura desligada'} · logs/{path.name}"
                else:
                    message = "Captura desligada"
                if dropped:
                    message += f" · {dropped} registros perdidos"
                self._hud_tcp_log_status.set(message)
        self._update_hud_play()
        anchor = game_hwnd or self._hud_render_anchor
        panel_w, panel_h = self._hud_dock_width, 30
        if viewport:
            left, top, vw, _ = viewport
            if self._hud_pos and self._hud_pos[0] is not None and self._hud_pos[1] is not None:
                px, py = self._clamp_hud_pos(self._hud_pos[0], self._hud_pos[1], panel_w, panel_h)
            else:
                px, py = self._clamp_hud_pos(left + (vw - panel_w) // 2, top, panel_w, panel_h)
        else:
            px, py = 0, 0

        sub_w = max(165, self._hud_submenu.winfo_reqwidth() if self._hud_submenu else 165)
        sub_h = max(60, self._hud_submenu.winfo_reqheight() if self._hud_submenu else 90)
        if self._hud_submenu_pos is not None:
            sx, sy = self._clamp_hud_pos(*self._hud_submenu_pos, sub_w, sub_h)
        else:
            btn = self._hud_submenu_buttons.get(self._hud_active_submenu)
            if btn is not None and self._hud_panel.winfo_ismapped():
                bx = px + max(0, btn.winfo_x())
            else:
                bx = px + (panel_w - sub_w) // 2
            sx, sy = self._clamp_hud_pos(bx, py + panel_h + 2, sub_w, sub_h)

        drw_w, drw_h = 430, 370
        if self._hud_drawer_pos is not None:
            dx, dy = self._clamp_hud_pos(*self._hud_drawer_pos, drw_w, drw_h)
        else:
            dx, dy = self._clamp_hud_pos(px + (panel_w - drw_w) // 2, py + panel_h + 2, drw_w, drw_h)

        windows = (
            (self._hud_panel, self._hud_panel_visible, panel_w, panel_h, px, py),
            (self._hud_submenu, self._hud_panel_visible and self._hud_active_submenu, sub_w, sub_h, sx, sy),
            (self._hud_drawer, self._hud_panel_visible and self._hud_active_drawer, drw_w, drw_h, dx, dy),
        )
        pin_rect = getattr(self, "_pin_dialog_screen_rect", None)
        pin_suppressed = pin_rect is not None and time.monotonic() < getattr(self, "_pin_hud_suppress_until", 0.0)
        if not pin_suppressed:
            self._pin_dialog_screen_rect = None
        check_topmost = time.monotonic() >= getattr(self, "_topmost_check_at", 0.0)
        if check_topmost:
            self._topmost_check_at = time.monotonic() + 0.4
        for window, visible, width, height, x, y in windows:
            if not window:
                continue
            if pin_suppressed and visible:
                r_left, r_top, r_right, r_bottom = pin_rect
                if x < r_right and x + width > r_left and y < r_bottom and y + height > r_top:
                    visible = False
            if not (foreground and viewport and visible):
                self._hide_hud_window(window)
                continue
            layout = (x, y, width, height, True)
            previous = getattr(window, "_hud_layout", None)
            hwnd = getattr(window, "_hud_hwnd", None)
            restack = (previous is None or not previous[4] or getattr(window, "_hud_anchor", None) != anchor
                       or getattr(window, "_hud_restack", False)
                       or (check_topmost and hwnd and not u32.GetWindowLongW(hwnd, -20) & 0x0008))  # WS_EX_TOPMOST
            if layout == previous and not restack:
                continue
            resized = previous is None or previous[2:4] != layout[2:4]
            size = (width, height) if resized else (0, 0)
            moved = previous is None or previous[:2] != layout[:2]
            if self._show_hud_window(window, x, y, *size, restack=restack, move=moved):
                window._hud_layout = layout
                window._hud_anchor = anchor
                window._hud_restack = False

    def _minimize_hud(self):
        self._close_hud_submenu()
        self._close_hud_drawer()
        self._hud_panel_visible = False
        self._hide_hud_window(self._hud_panel)

    def _restore_hud(self):
        self._hud_panel_visible = True
        self._focus_hud_game()

    def _stop_hud_tray(self):
        if self._hud_tray:
            try:
                self._hud_tray.stop()
            except Exception:
                pass
            self._hud_tray = None

    def _toggle_overlay_from_tray(self):
        """Alterna visibilidade do overlay e do painel HUD a partir do menu da bandeja."""
        currently_visible = bool(self._overlay_visible and self._hud_panel_visible)
        new_visible = not currently_visible
        self._set_hud_overlay(new_visible)
        if new_visible:
            self._hud_panel_visible = True
            self._focus_hud_game()
        else:
            self._close_hud_submenu()
            self._close_hud_drawer()
            self._hud_panel_visible = False
            self._hide_hud_window(self._hud_panel)
        print(f"[Tray] Overlay {'visível' if new_visible else 'oculto'}.", flush=True)

    def _toggle_automation_from_tray(self):
        """Alterna Pausa/Retomada da automação a partir do menu da bandeja."""
        self._set_hud_running(not self._automation_running)
        print(f"[Tray] Automação {'retomada' if self._automation_running else 'pausada'}.", flush=True)

    def _request_exit_from_tray(self, stop_event: Event | None = None):
        """Encerra o relay, o loop do overlay e a janela raiz limpamente."""
        relay = getattr(self, "_packet_relay", None)
        if (
            relay is not None
            and callable(getattr(relay, "has_active_seq_offset", None))
            and relay.has_active_seq_offset()
        ):
            choice = messagebox.askyesnocancel(
                "Ragnalok — Conexão ativa com injeção",
                "Foram injetados pacotes nesta sessão do mapa (tradutor SEQ/ACK ativo).\n"
                "Encerrar o Ragnalok agora pode desconectar o Ragexe.exe do servidor.\n\n"
                "Sim: Minimizar/ocultar para a bandeja (recomendado)\n"
                "Não: Encerrar mesmo assim\n"
                "Cancelar: Voltar",
            )
            if choice is True:
                self._set_hud_overlay(False)
                self._close_hud_submenu()
                self._close_hud_drawer()
                self._hud_panel_visible = False
                self._hide_hud_window(self._hud_panel)
                return
            if choice is None:
                return
        print("[Tray] Encerrando Ragnalok...", flush=True)
        try:
            from graceful_shutdown import request_graceful_shutdown
            if request_graceful_shutdown("TRAY_EXIT"):
                return
        except Exception:
            pass
        if stop_event is not None:
            stop_event.set()
        try:
            self._set_hud_running(False)
        except Exception:
            pass
        try:
            self.close()
        except Exception:
            pass
        try:
            self.root.quit()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def _toggle_auto_loot(self):
        if not self.auto_loot and (self.travel_plan or self._city_travel_state or self._kafra_cycle):
            self._click_debug("[Auto-Loot] Bloqueado durante viagem ou fluxo da Kafra.")
            return
        self.auto_loot = not self.auto_loot
        if hasattr(self, "_loot_enabled_var"):
            self._loot_enabled_var.set(self.auto_loot)
        self._save_hud_setting("bot_loot_enabled", self.auto_loot)
        if self.auto_loot:
            self._resume_hud_automation()
        if not self.auto_loot and not self.auto_farm:
            self._locked_drop_gid = None
        if getattr(self, "_net_farm_controller", None) is not None:
            self._net_farm_controller.set_options(loot_enabled=self.auto_loot)
        self._sync_net_farm_controller()
        print(f"[Auto-Loot] {'ON' if self.auto_loot else 'OFF'}", flush=True)

    def _stop_hud_actions(self):
        self._set_hud_running(False)
        self._pending_hud_interaction = None
        self._pin_click_probe = None
        self._hud_npc_line_target = None
        self._kafra_manual = False
        self._kafra_cycle = None
        if self.auto_farm:
            self._toggle_auto_farm()
        if self.auto_loot:
            self._toggle_auto_loot()
        if self.auto_patrol:
            self._toggle_auto_patrol()
        self._clear_recovery_navigation()
        self.travel_plan = None
        self._city_travel_state = None
        self._travel_allowed_portal = None
        self._reset_survival()
        self._respawn_started = 0.0
        self._sync_net_farm_controller()
        self._close_hud_drawer()
        self._focus_hud_game()

    def _hud_travel(self, target, mode):
        if not target:
            return False
        if self._kafra_cycle:
            print("[Viagem] O ciclo do armazém está em andamento.", flush=True)
            return False
        self._close_hud_drawer()
        if self._relay_active():
            norm_target = str(target).strip().lower().removesuffix(".gat").removesuffix(".rsw")
            cities = (self.world_routes_data or {}).get("cities", {})
            if norm_target in cities and isinstance(cities[norm_target], dict):
                norm_target = str(cities[norm_target].get("map") or norm_target).lower()
            aliases = (self.world_routes_data or {}).get("aliases", {})
            if norm_target in aliases:
                norm_target = str(aliases[norm_target]).lower()
            self._travel_goal_pending = (norm_target, "farm" if mode == "farm" else "travel")
            self._sync_net_farm_controller()
            ctrl = getattr(self, "_net_farm_controller", None)
            if ctrl is not None:
                ctrl.set_travel_goal(norm_target, mode=mode)
                print(f"[Viagem TCP] Rota multi-mapa iniciada -> {norm_target} (modo={mode}).", flush=True)
                self._focus_hud_game()
                return True
        if self.start_travel_plan(target, mode=mode):
            self._resume_hud_automation()
            self._focus_hud_game()
            return True
        return False

    def _resume_hud_automation(self):
        now = time.monotonic()
        self._hud_drawer_paused = False
        self._finish_hud_edit()
        if self._hud_binding_action is not None:
            self._cancel_hud_binding()
        self._hud_click_grace = (now - 0.3, now + 0.8)
        self._hud_manual_clicks.clear()
        self._set_hud_running(True)
        print("[Automação] Retomada", flush=True)

    def _toggle_minimap_nav(self):
        self.minimap_nav = not self.minimap_nav
        if self.minimap_nav:
            self._resume_hud_automation()
        else:
            self._minimap_path_request = None

    def _hud_walk_to(self, x, y):
        try:
            rx, ry = int(x), int(y)
        except ValueError:
            return
        current_map = getattr(getattr(self.feed, "world", None), "map", "") or ""
        if not current_map:
            return
        terrain = getattr(self.feed, "terrain", None)
        gat = terrain.for_map(current_map, blocking=False) if terrain else None
        if gat and not gat.is_walkable(rx, ry):
            nearby = ((rx + dx, ry + dy) for dx in range(-4, 5) for dy in range(-4, 5))
            walkable = (cell for cell in nearby if gat.is_walkable(*cell))
            best = min(walkable, key=lambda cell: math.hypot(cell[0] - rx, cell[1] - ry), default=None)
            if best is None:
                return
            rx, ry = best
        self.auto_patrol = False
        self._clear_patrol_route()
        self.manual_nav_goal = (current_map, rx, ry)
        self.nav_goal = self.manual_nav_goal
        self._close_hud_drawer()
        self._resume_hud_automation()
        self._focus_hud_game()

    def _hud_navi(self, text):
        current_map = getattr(getattr(self.feed, "world", None), "map", "") or ""
        target = parse_navi_command(text.strip(), current_map)
        if target:
            self.manual_nav_goal = None
            self.nav_goal = (target["map"], target["x"], target["y"])
            self._close_hud_drawer()
            self._focus_hud_game()
        else:
            self._click_debug(f"[Navi] Formato inválido: {text!r}")

    def _recalibrate_camera_ram(self):
        camera = getattr(self.feed, "camera", None)
        if camera is None:
            return
        camera.attach_win32_camera(getattr(camera, "pid", None))
        if hasattr(self, "_hud_camera_mode_var"):
            self._hud_camera_mode_var.set("Câmera: reconectando leitura RAM 3D...")

    def _update_hud(self):
        world = getattr(self.feed, "world", None)
        now = time.monotonic()
        if world:
            with world.lock:
                deaths = [dead for dead in world.recent_dead_mobs
                          if dead.get("time", 0.0) > self._kill_history_last_check]
            for dead in deaths:
                cid = dead.get("catalog_id", 0)
                if cid:
                    name = self.names.get("mob", {}).get(cid, f"Mob #{cid}")
                    self._session_kills[name] += 1
                    self._session_kill_count += 1
            if deaths:
                self._kill_history_last_check = max(dead["time"] for dead in deaths)

        stats = self.last_stats or {}
        snapshot = self.last
        map_name = stats.get("current_map") or stats.get("map") or getattr(snapshot, "map", None) or "—"
        player = getattr(snapshot, "player", None)
        pos = stats.get("pos") or (player.cell() if player else None)
        coords = f"({int(pos[0])}, {int(pos[1])})" if pos and None not in pos else "(—, —)"
        weight = stats.get("weight_ratio", getattr(snapshot, "weight_ratio", 0.0))
        slots = stats.get("estimated_slots_used", 0)
        if self._world_map_notice and now < self._world_map_notice[1]:
            status = f"[WorldMap] {self._world_map_notice[0]}"
        elif self._world_map_notice and now >= self._world_map_notice[1]:
            self._world_map_notice = None
            status = self._travel_caption(self.travel_plan) if self.travel_plan else (
                f"{map_name} {coords}  |  Peso {weight:.0%}  |  Slots: {slots}/100  |  {self._hud_elapsed()}"
            )
        else:
            status = self._travel_caption(self.travel_plan) if self.travel_plan else (
                f"{map_name} {coords}  |  Peso {weight:.0%}  |  Slots: {slots}/100  |  {self._hud_elapsed()}"
            )
        self._hud_status.set(status)
        if hasattr(self, "_hud_camera_mode_var"):
            camera = getattr(self.feed, "camera", None)
            if getattr(camera, "using_ram_matrix", False):
                self._hud_camera_mode_var.set("Câmera: RAM 3D Matrix (64B)")
            else:
                self._hud_camera_mode_var.set("Câmera: Pausada (aguardando Ragexe.exe)")
        for attr, button in self._hud_btns.items():
            button.configure(bg="#3b82f6" if getattr(self, attr) else "#222638")
        for title, button in self._hud_drawer_buttons.items():
            button.configure(bg="#8b5cf6" if title == self._hud_active_drawer else "#222638")
        for title, button in self._hud_submenu_buttons.items():
            button.configure(bg="#8b5cf6" if title == self._hud_active_submenu else "#222638")
        self._refresh_hud_drawer(now)
        self._hud_update_after = self.root.after(200, self._update_hud)

    def _hud_elapsed(self):
        minutes, seconds = divmod(int(self._session_active_seconds), 60)
        hours, minutes = divmod(minutes, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"

    def _refresh_hud_drawer(self, now):
        active = self._hud_active_drawer
        if active == "Resumo":
            self._hud_summary.configure(text=f"Tempo ativo {self._hud_elapsed()}  |  Abates {self._session_kill_count}")
            with self._session_items_lock:
                items = self._session_items.copy()
                item_ids_snap = {k: set(v) for k, v in self._session_item_ids.items()}
            ordered_kills = sorted(self._session_kills.items(), key=lambda item: (-item[1], item[0].casefold()))
            self._set_hud_list(self._hud_kills_list, ((name, f"{name} x{count}") for name, count in ordered_kills))
            ordered_items = sorted(items.items(), key=lambda item: (-item[1], item[0].casefold()))
            if hasattr(self._hud_items_list, "set_rows"):
                cat_idx = getattr(self, "_grf_catalog_index", None)
                item_rows = []
                for name, count in ordered_items:
                    s_ids = item_ids_snap.get(name)
                    iid = next(iter(s_ids), None) if s_ids else (cat_idx.get_item_id_by_name(name) if cat_idx else None)
                    item_rows.append((name, f"{name} x{count}", iid))
                self._hud_items_list.set_rows(item_rows)
            else:
                self._set_hud_list(self._hud_items_list, ((name, f"{name} x{count}") for name, count in ordered_items))
        elif active in ("Mobs W/B", "NPCs"):
            self._refresh_hud_entities(now, active)

    def _refresh_hud_entities(self, now, active):
        world = getattr(self.feed, "world", None)
        if not world:
            return
        with world.lock:
            pos = world.player.cell() if world.player else None
            if pos and None in pos:
                pos = None
            current_map = world.map
            entities = [(kind, aid, ent.catalog_id, ent.track.target,
                         world.npc_name(aid, ent.catalog_id, ent.track.target, current_map) if kind == "npc" else None)
                        for (kind, aid), ent in world.entity_items() if kind in ("mob", "npc", "warp")]
        mobs, nearby = [], []
        for kind, aid, cid, (x, y), name in entities:
            distance = math.hypot(x - pos[0], y - pos[1]) if pos else math.inf
            if kind == "mob":
                name = self.names.get("mob", {}).get(cid, f"Mob #{cid}")
                mobs.append((distance, (cid, f"{name} (#{cid})")))
            elif pos and max(abs(x - pos[0]), abs(y - pos[1])) <= 30:
                if kind == "npc" and cid in (111, 139, 32767):
                    continue
                color = npc_colors(cid, name)[0] if kind == "npc" else "#22d3ee"
                name = name or (f"NPC #{aid}" if kind == "npc" else f"Portal #{aid}")
                nearby.append((distance, ((kind, aid), f"{name} · {distance:.1f} células · ({x}, {y})",
                                          current_map, color)))
        if active == "Mobs W/B":
            ordered = sorted(mobs, key=lambda item: item[0])
            unique_rows = list(dict.fromkeys(row for _, row in ordered))
            if hasattr(self._mobs_listbox, "set_rows"):
                self._mobs_listbox.set_rows([(cid, txt, cid) for cid, txt in unique_rows])
            else:
                self._set_hud_list(self._mobs_listbox, unique_rows)
        else:
            nearby.sort(key=lambda item: item[0])
            rows = tuple(entry for _, entry in nearby)
            if rows != getattr(self._npc_listbox, "_hud_rows", ()):
                self._set_hud_list(self._npc_listbox, rows)
                for index, entry in enumerate(rows):
                    self._npc_listbox.itemconfigure(index, fg=entry[3])

    def _hud_interact(self):
        indices = self._npc_listbox.curselection()
        if not indices:
            return
        self._pending_hud_interaction = self._npc_listbox._hud_rows[indices[0]]
        self._close_hud_drawer()

    def _run_hud_interaction(self, selection):
        if self._is_pin_entry_active():
            return
        (kind, aid), _, selected_map, _ = selection
        world = getattr(self.feed, "world", None)
        if world is None:
            return
        with world.lock:
            target = world.entity(kind, aid)
            if (target is None or world.map != selected_map or not world.player
                    or world.npc_dialog.get("open")):
                return
            tx, ty = map(round, target.track.target)
        self._clear_patrol_route()
        self.manual_nav_goal = None
        self.patrol_target_route = (selected_map, tx, ty, aid)
        self.active_nav_color = "#A78BFA"
        self._focus_hud_game()

    def _handle_city_travel(self, snapshot, px, py):
        """Gerencia viagem autônoma para outra cidade via portais a pé ou teleporte Kafra via teclado."""
        if self._relay_active():
            self._city_travel_state = None
            return
        if not self._city_travel_state or px is None or py is None:
            return

        now = time.monotonic()
        curr_map = getattr(getattr(self.feed, "world", None), "map", "") or ""
        curr_map = curr_map.lower().removesuffix(".gat").removesuffix(".rsw")
        mode = self._city_travel_state.get("mode")
        target_city = self._city_travel_state.get("target_city", "").lower()
        if target_city == "juno":
            target_city = "yuno"

        # Chegamos ao destino?
        if curr_map and matches_city(curr_map, target_city):
            self._click_debug(f"CIDADE: Viagem concluída! Chegamos a {target_city}.")
            self._city_travel_state = None
            self.nav_goal = None
            self.patrol_target_route = None
            return

        # ── Modo Caminhada por Portais (distância <= 2 mapas) ──
        if mode == "walk":
            route = self._city_travel_state.get("route", [])
            step_idx = self._city_travel_state.get("step_idx", 0)
            if step_idx < len(route):
                m_from, m_to, port_x, port_y = route[step_idx]
                if curr_map == m_to:
                    self._city_travel_state["step_idx"] = step_idx + 1
                    if step_idx + 1 >= len(route):
                        self._click_debug(f"CIDADE: Viagem a pé concluída! Chegamos a {target_city}.")
                        self._city_travel_state = None
                        self.patrol_target_route = None
                        return
                    m_from, m_to, port_x, port_y = route[step_idx + 1]

                self.nav_goal = (m_from, port_x, port_y)
                self.patrol_target_route = (m_from, port_x, port_y, "warp")

        # ── Modo Kafra (Teleporte adaptativo via hardware keys e máquina de estados) ──
        elif mode == "kafra":
            # Trava de segurança: verifica se a Kafra do mapa atual possui teleporte habilitado no JSON
            net = load_kafra_network()
            _, entry = get_kafra_network_map_entry(curr_map, net)
            if entry and "teleport" not in entry.get("services", []):
                self._click_debug(f"[Kafra] Kafra em {curr_map} não possui serviço de teleporte! Cancelando teleporte.")
                self._city_travel_state = None
                self.travel_plan = None
                return

            vp_obj = getattr(self.feed, "viewport", None)
            target_hwnd = getattr(vp_obj, "handle", None) if vp_obj else None
            target_hwnd = self.get_game_hwnd(target_hwnd)

            world = self.feed.world
            with world.lock:
                dialog = world._npc_dialog_snapshot()
            state = self._city_travel_state
            if "kafra_location" not in state:
                locations = self._kafra_locations_for_map(curr_map)
                selected = state.get("kafra_pos")
                if selected is not None:
                    locations = tuple(loc for loc in locations if (loc["x"], loc["y"]) == tuple(selected))
                if not locations:
                    self._click_debug(f"[Kafra] Coordenada cadastrada indisponível em {curr_map}.")
                    self._city_travel_state = None
                    self.nav_goal = self.patrol_target_route = None
                    return
                state["kafra_location"] = min(locations, key=lambda loc: math.dist((px, py), (loc["x"], loc["y"])))
                state["kafra_leg"] = {"blocked": {}, "deadline": now + 120}
            location = state["kafra_location"]
            leg = state["kafra_leg"]
            if pending := leg.get("menu_action"):
                if not pending.done():
                    return
                leg.pop("menu_action")
                if (sent_at := pending.result()) is None:
                    self._city_travel_state = None
                    return
                leg["dialog_wait_until"] = sent_at + 1.5
                leg["next_dialog_at"] = sent_at + 4.5
                leg["menu_select_cooldown_until"] = max(leg.get("menu_select_cooldown_until", 0.0), sent_at + 1.5)
            if not self._kafra_dialog_ready(leg, dialog, world, leg, now):
                return
            matches = self._dialog_matches_target_kafra(world, dialog, leg, curr_map, location)
            new_dialog = dialog.get("seq") != leg.get("handled_seq")
            allowed = self._dialog_action_guard(dialog, lambda: self._city_travel_state is state)
            if matches and new_dialog and dialog["dialog_has_close"]:
                self._send_kafra_next(leg, dialog, allowed)
                return
            if not dialog.get("open"):
                status = self._approach_registered_kafra(snapshot, world, leg, location, (px, py), now, target_hwnd)
                if status in ("movement_unconfirmed", "no_clickable_step", "no_gat_path") and now < leg["deadline"]:
                    retries = leg.get("walk_retries", 0) + 1
                    if retries <= 3:
                        state["kafra_leg"] = {"blocked": {}, "deadline": leg["deadline"], "walk_retries": retries}
                        self.active_nav_path = None
                        self._clear_locked_nav_path()
                        self._click_debug(
                            f"[Kafra] {self._travel_walk_error(status, (location['x'], location['y']))} "
                            f"Recalculando a partir de {curr_map} em {(round(px), round(py))}."
                        )
                        return
                failure = self._travel_walk_error(status, (location["x"], location["y"]))
                if status == "missing_gat":
                    failure = f"Terreno .gat de {curr_map} indisponível."
                if now >= leg["deadline"] or failure:
                    self._click_debug(f"[Kafra] {failure or 'Tempo limite para abrir o diálogo.'}")
                    self._city_travel_state = None
                return
            if not matches:
                if self._dismiss_settings_window(now, force_check=True):
                    return
                if now >= leg.get("next_dialog_at", 0.0) and self._send_game_key(0x1B):
                    leg["next_dialog_at"] = now + 2.0
                return
            if not new_dialog:
                if self._dismiss_settings_window(now, force_check=True):
                    return
                if now >= leg.get("next_dialog_at", now + 1.0) and self._send_game_key(0x1B):
                    leg["next_dialog_at"] = now + 2.0
                return
            if options := self._kafra_menu_options(leg, dialog):
                selecting_service = not leg.get("teleport_selected")
                raw = dialog["dialog_menu_raw_options"]
                if selecting_service:
                    normalized = [_normalize_menu_text(option) for option in options]
                    index = self._kafra_keyword_index(normalized, ("teleporte", "teleport", "warp", "teletransporte"),
                                                      raw=raw, token="0ma0AQ", skip_cancel=True)
                    if index is None:
                        index = self._kafra_fallback_menu_index(options, raw=raw, action="teleport", submenu=False)
                else:
                    index = _kafra_destination_index(options, raw, target_city, entry)
                    if index is None:
                        for bridge_city in ("aldebaran", "geffen", "izlude", "prontera", "yuno",
                                            "rachel", "morocc", "payon", "alberta"):
                            index = _kafra_destination_index(options, raw, bridge_city, entry)
                            if index is not None:
                                break
                if index is not None:
                    if self._try_select_kafra_menu(leg, dialog, options, index, allowed, now) and selecting_service:
                        leg["teleport_selected"] = True
                else:
                    normalized = [_normalize_menu_text(option) for option in options]
                    index = self._kafra_keyword_index(normalized, ("cancelar", "cancel", "sair", "fechar"),
                                                      raw=raw, token="1Wa0AQ")
                    if index is None:
                        self._send_game_key(0x1B)
                    else:
                        self._try_select_kafra_menu(leg, dialog, options, index, allowed, now)
            elif dialog["dialog_has_next"]:
                self._send_kafra_next(leg, dialog, allowed)

    def _poll_world_map_keys(self, foreground):
        if self._hud_edit is not None or not self._is_game_focused(foreground):
            self._world_map_keys = None
            return
        control = bool(u32.GetAsyncKeyState(0x11) & 0x8000)
        toggle = control and any(u32.GetAsyncKeyState(key) & 0x8000 for key in (0xDE, 0xC0))
        escape = bool(u32.GetAsyncKeyState(0x1B) & 0x8000)
        previous, self._world_map_keys = self._world_map_keys, (toggle, escape)
        if previous is None:
            return
        if toggle and not previous[0]:
            self._world_map_open = not self._world_map_open
            if not self._world_map_open:
                self._close_world_map_popup()
        if escape and not previous[1]:
            self._world_map_open = False
            self._close_world_map_popup()


    def _skip_hud_tier3(self, weight_pct):
        return weight_pct >= self.tier3_max_weight_pct or (
            self._ignore_tier3_over_60.get() and weight_pct > 60
        )


    def _start_world_map_travel(self, target, mode):
        self._close_world_map_popup()
        if not self._hud_travel(target, mode):
            return
        completion = Future()
        if self._send_game_key(0x1B, restore_focus=True, completion=completion):
            self._world_map_open = False
            if self.travel_plan:
                self.travel_plan["world_map_close"] = completion
        elif self.travel_plan:
            self._finish_travel_plan(self.travel_plan, "O mapa-múndi não pôde ser fechado.")

    def _get_world_map_region_entries(self, region_filter=None):
        entries = self.world_map_regions_data.get("maps", [])
        reg = region_filter or getattr(self, "_world_map_region", "all") or "all"
        if reg == "all":
            return entries
        if reg == "dungeons_submaps":
            return [e for e in entries if e.get("region") == "dungeons_submaps"
                    or e.get("layer") in ("dungeon", "factory_lab", "submap")]
        return [e for e in entries if e.get("region") == reg]

    def _get_world_map_candidates(self, rx, ry, region_filter=None):
        reg = region_filter or getattr(self, "_world_map_region", "all") or "all"
        entries = self._get_world_map_region_entries(reg)
        if not entries:
            return []
        rx = max(0.0, min(1.0, float(rx)))
        ry = max(0.0, min(1.0, float(ry)))
        matches = []
        for entry in entries:
            ex = float(entry.get("rx", 0.5))
            ey = float(entry.get("ry", 0.5))
            rad = float(entry.get("radius", 0.05))
            dist = math.hypot(rx - ex, ry - ey)
            if dist <= rad:
                matches.append((dist, entry))
        if not matches:
            return []
        if reg == "dungeons_submaps":
            layer_rank = {"dungeon": 0, "factory_lab": 1, "submap": 2, "field": 3, "city": 4}
        else:
            layer_rank = {"city": 0, "field": 1, "factory_lab": 2, "dungeon": 3, "submap": 4}
        matches.sort(key=lambda item: (layer_rank.get(item[1].get("layer", "field"), 5), item[0]))
        return [entry for _, entry in matches]

    def _get_world_map_entry(self, u, v):
        candidates = self._get_world_map_candidates(u, v, region_filter=getattr(self, "_world_map_region", "all"))
        return candidates[0] if candidates else None

    def _show_world_map_notice(self, message, duration=3.0):
        self._world_map_notice = (str(message), time.monotonic() + duration)
        if getattr(self, "_world_map_hud_notice_var", None) is not None:
            self._world_map_hud_notice_var.set(str(message))

    def _show_world_map_popup(self, entry, sx, sy, candidates=None):
        self._close_world_map_popup()
        popup = tk.Toplevel(self.root)
        popup.withdraw()
        popup.overrideredirect(True)
        popup.attributes("-topmost", True, "-toolwindow", True)
        popup.configure(bg="#0F172A", highlightthickness=1, highlightbackground="#3B82F6")

        px = max(10, min(sx + 12, self.root.winfo_screenwidth() - 250))
        py = max(10, min(sy + 12, self.root.winfo_screenheight() - 160))
        popup.geometry(f"+{px}+{py}")

        pad_f = tk.Frame(popup, bg="#0F172A", padx=8, pady=6)
        pad_f.pack()

        selected_entry = [entry]
        title_var = tk.StringVar(value=entry.get("label") or entry.get("map_name", ""))
        mobs_var = tk.StringVar(value=f"Monstros: {entry['mobs']}" if entry.get("mobs") else "")

        head_f = tk.Frame(pad_f, bg="#0F172A")
        head_f.pack(fill="x", pady=(0, 2))
        tk.Label(head_f, textvariable=title_var,
                 bg="#0F172A", fg="#F8FAFC", font=("Segoe UI", 8, "bold")).pack(side="left")
        btn_close = tk.Label(head_f, text="✕", bg="#0F172A", fg="#94A3B8", font=("Segoe UI", 8), cursor="hand2")
        btn_close.pack(side="right")
        btn_close.bind("<Button-1>", lambda _e: self._close_world_map_popup())

        tk.Label(pad_f, textvariable=mobs_var, bg="#0F172A", fg="#94A3B8",
                 font=("Segoe UI", 7), wraplength=220, justify="left").pack(anchor="w", pady=(0, 4))

        if candidates and len(candidates) > 1:
            cand_f = tk.Frame(pad_f, bg="#0F172A")
            cand_f.pack(fill="x", pady=(0, 4))
            for cand in candidates[:4]:
                lbl = cand.get("label") or cand["map_name"]
                short = lbl if len(lbl) <= 14 else cand["map_name"]
                tk.Button(
                    cand_f, text=short, bg="#1E293B", fg="#E2E8F0", font=("Segoe UI", 7),
                    relief="flat", cursor="hand2", padx=4, pady=1,
                    command=lambda c=cand: (
                        selected_entry.__setitem__(0, c),
                        title_var.set(c.get("label") or c.get("map_name", "")),
                        mobs_var.set(f"Monstros: {c['mobs']}" if c.get("mobs") else ""),
                    ),
                ).pack(side="left", padx=(0, 2))

        btns_f = tk.Frame(pad_f, bg="#0F172A")
        btns_f.pack(fill="x", pady=2)

        def _on_travel():
            self._start_world_map_travel(selected_entry[0]["map_name"], "travel")

        def _on_farm():
            self._start_world_map_travel(selected_entry[0]["map_name"], "farm")

        tk.Button(btns_f, text="Viajar", command=_on_travel,
                  bg="#2563EB", fg="#F8FAFC", font=("Segoe UI", 7, "bold"),
                  relief="flat", cursor="hand2").pack(side="left", padx=(0, 4))

        tk.Button(btns_f, text="Viajar & Farmar", command=_on_farm,
                  bg="#059669", fg="#F8FAFC", font=("Segoe UI", 7, "bold"),
                  relief="flat", cursor="hand2").pack(side="left")

        self._world_map_popup = popup
        self._show_hud_window(popup, px, py)

    def _close_world_map_popup(self):
        if getattr(self, "_world_map_popup", None):
            try:
                self._world_map_popup.destroy()
            except Exception:
                pass
            self._world_map_popup = None


    def _toggle_auto_farm(self):
        if not self.auto_farm and (self.travel_plan or self._city_travel_state or self._kafra_cycle):
            self._click_debug("[Auto-Farm] Bloqueado durante viagem ou fluxo da Kafra.")
            return
        self.auto_farm = not self.auto_farm
        if hasattr(self, "_combat_enabled_var"):
            self._combat_enabled_var.set(self.auto_farm)
        self._save_hud_setting("bot_combat_enabled", self.auto_farm)
        if self.auto_farm:
            self._resume_hud_automation()
            self.farm_map = getattr(getattr(self.feed, "world", None), "map", None) or getattr(self, "current_map", "")
        else:
            self._finish_farm_lock("Auto-Farm desativado")
            self.locked_combat_mob_gid = None
            if hasattr(getattr(self.feed, "world", None), "locked_combat_mob_gid"):
                self.feed.world.locked_combat_mob_gid = None
            if not self.auto_patrol:
                self.farm_map = None
        if getattr(self, "_net_farm_controller", None) is not None:
            self._net_farm_controller.set_options(combat_enabled=self.auto_farm)
        self._sync_net_farm_controller()
        print(f"[Auto-Farm] {'ON' if self.auto_farm else 'OFF'}", flush=True)

    def _toggle_auto_patrol(self):
        if not self.auto_patrol and (self.travel_plan or self._city_travel_state or self._kafra_cycle):
            self._click_debug("[Auto-Patrol / Roam] Bloqueado durante viagem ou fluxo da Kafra.")
            return
        self.auto_patrol = not self.auto_patrol
        if self.auto_patrol:
            self._resume_hud_automation()
            self.farm_map = getattr(getattr(self.feed, "world", None), "map", None) or getattr(self, "current_map", "")
        else:
            self._clear_patrol_route()
            if not self.auto_farm:
                self.farm_map = None
        self._sync_net_farm_controller()
        print(f"[Auto-Patrol / Roam] {'ON' if self.auto_patrol else 'OFF'}", flush=True)

