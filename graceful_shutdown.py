"""Gerenciador universal e thread-safe de encerramento seguro (GracefulShutdownManager)."""
from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import signal
import sys
import threading
from typing import Any, Callable


_CONSOLE_CTRL_NAMES = {
    0: "CTRL_C_EVENT",
    1: "CTRL_BREAK_EVENT",
    2: "CTRL_CLOSE_EVENT",
    5: "CTRL_LOGOFF_EVENT",
    6: "CTRL_SHUTDOWN_EVENT",
}

_CONSOLE_HANDLER_REF = None
_HOOKS_INSTALLED = False
_HOOKS_LOCK = threading.Lock()


class GracefulShutdownManager:
    """Coordena encerramento idempotente entre Win32 WndProc, console, sinais, BotFarmController e PacketRelay."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started: bool = False
        self.shutting_down: bool = False
        self.status_text: str = ""
        self.reason: str = ""
        self.shutdown_complete_event = threading.Event()

        self._relay: Any = None
        self._overlay: Any = None
        self._root: Any = None
        self._stop_event: threading.Event | None = None
        self._tray: Any = None
        self._controller: Any = None
        self._controller_getter: Callable[[], Any] | None = None
        self._worker: threading.Thread | None = None

    def configure(
        self,
        *,
        relay: Any = None,
        overlay: Any = None,
        root: Any = None,
        stop_event: threading.Event | None = None,
        tray: Any = None,
        controller: Any = None,
        controller_getter: Callable[[], Any] | None = None,
    ) -> None:
        with self._lock:
            if relay is not None:
                self._relay = relay
            if overlay is not None:
                self._overlay = overlay
            if root is not None:
                self._root = root
            if stop_event is not None:
                self._stop_event = stop_event
            if tray is not None:
                self._tray = tray
            if controller is not None:
                self._controller = controller
            if controller_getter is not None:
                self._controller_getter = controller_getter

    def _resolve_controller(self) -> Any:
        ctrl = self._controller
        if ctrl is None and callable(self._controller_getter):
            try:
                ctrl = self._controller_getter()
            except Exception:
                ctrl = None
        if ctrl is None and self._overlay is not None:
            ctrl = getattr(self._overlay, "_net_farm_controller", None)
        return ctrl

    def request_graceful_shutdown(self, reason: str = "UNKNOWN") -> bool:
        """Inicia o encerramento seguro uma única vez de forma thread-safe e não-bloqueante."""
        with self._lock:
            if self._started:
                return False
            self._started = True
            self.shutting_down = True
            self.reason = str(reason or "UNKNOWN")
            self.status_text = "Encerrando com segurança... aguarde"
            relay = self._relay
            overlay = self._overlay
            root = self._root
            ctrl = self._resolve_controller()

        print(f"[Shutdown] Encerrando com segurança (motivo={self.reason})...", flush=True)

        # Bloqueia imediatamente novas injeções do bot antes mesmo da thread worker iniciar
        if ctrl is not None:
            try:
                ctrl.pause()
            except Exception:
                pass
        if relay is not None:
            try:
                relay._bot_paused = True
                relay._abort_pending_inject = True
                cancel_fn = getattr(relay, "cancel_pending_injects", None)
                if callable(cancel_fn):
                    cancel_fn()
            except Exception:
                pass

        # Solicita redesenho imediato do HUD para exibir o banner de encerramento
        if root is not None and overlay is not None:
            try:
                root.after(0, lambda: self._trigger_overlay_redraw(overlay))
            except Exception:
                pass

        worker = threading.Thread(
            target=self._run_shutdown,
            name="GracefulShutdownWorker",
            daemon=False,
        )
        with self._lock:
            self._worker = worker
        worker.start()
        return True

    @staticmethod
    def _trigger_overlay_redraw(overlay: Any) -> None:
        try:
            fn = getattr(overlay, "_refresh_frame", None)
            if callable(fn):
                fn()
        except Exception:
            pass

    def _run_shutdown(self) -> None:
        with self._lock:
            relay = self._relay
            overlay = self._overlay
            root = self._root
            stop_event = self._stop_event
            tray = self._tray
            ctrl = self._resolve_controller()

        try:
            if ctrl is not None:
                try:
                    ctrl.stop()
                except Exception as exc:
                    print(f"[Shutdown] Aviso ao parar BotFarmController: {exc}", flush=True)

            if relay is not None:
                try:
                    drain_fn = getattr(relay, "graceful_drain_and_close", None)
                    if callable(drain_fn):
                        drain_fn(max_wait=1.8, quiet_s=0.35)
                    else:
                        relay.stop(force=True)
                except Exception as exc:
                    print(f"[Shutdown] Aviso ao drenar/fechar PacketRelay: {exc}", flush=True)

            if stop_event is not None:
                try:
                    stop_event.set()
                except Exception:
                    pass

            if tray is not None:
                try:
                    tray.stop()
                except Exception:
                    pass
        finally:
            self.shutdown_complete_event.set()
            self._finish_ui_exit(root, overlay)

    def _finish_ui_exit(self, root: Any, overlay: Any) -> None:
        if root is not None:
            try:
                def _teardown_on_tk() -> None:
                    try:
                        if overlay is not None and hasattr(overlay, "close"):
                            overlay.close()
                    except Exception:
                        pass
                    try:
                        root.quit()
                    except Exception:
                        pass
                    try:
                        root.destroy()
                    except Exception:
                        pass
                    try:
                        ctypes.windll.user32.PostQuitMessage(0)
                    except Exception:
                        pass

                root.after(0, _teardown_on_tk)
                return
            except Exception:
                pass

        if overlay is not None and hasattr(overlay, "close"):
            try:
                overlay.close()
            except Exception:
                pass
        try:
            ctypes.windll.user32.PostQuitMessage(0)
        except Exception:
            pass


_MANAGER = GracefulShutdownManager()


def get_shutdown_manager() -> GracefulShutdownManager:
    return _MANAGER


def request_graceful_shutdown(reason: str = "UNKNOWN") -> bool:
    return _MANAGER.request_graceful_shutdown(reason)


def install_shutdown_hooks() -> None:
    """Instala SetConsoleCtrlHandler, signal(SIGINT/SIGTERM) e atexit uma única vez."""
    global _CONSOLE_HANDLER_REF, _HOOKS_INSTALLED
    with _HOOKS_LOCK:
        if _HOOKS_INSTALLED:
            return
        _HOOKS_INSTALLED = True

    if sys.platform == "win32":
        try:
            PHANDLER_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

            def _console_ctrl_handler(ctrl_type: int) -> bool:
                name = _CONSOLE_CTRL_NAMES.get(int(ctrl_type), f"CTRL_{ctrl_type}")
                _MANAGER.request_graceful_shutdown(name)
                _MANAGER.shutdown_complete_event.wait(timeout=4.2)
                return True

            _CONSOLE_HANDLER_REF = PHANDLER_ROUTINE(_console_ctrl_handler)
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleCtrlHandler.argtypes = (PHANDLER_ROUTINE, wintypes.BOOL)
            kernel32.SetConsoleCtrlHandler.restype = wintypes.BOOL
            kernel32.SetConsoleCtrlHandler(_CONSOLE_HANDLER_REF, True)
        except Exception as exc:
            print(f"[Shutdown] Aviso ao registrar SetConsoleCtrlHandler: {exc}", flush=True)

    def _signal_handler(signum: int, _frame: Any) -> None:
        try:
            sig_name = signal.Signals(signum).name
        except Exception:
            sig_name = f"SIG_{signum}"
        _MANAGER.request_graceful_shutdown(sig_name)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _signal_handler)
            except Exception:
                pass

    def _on_atexit() -> None:
        if _MANAGER.request_graceful_shutdown("ATEXIT"):
            _MANAGER.shutdown_complete_event.wait(timeout=4.2)
        elif not _MANAGER.shutdown_complete_event.is_set():
            _MANAGER.shutdown_complete_event.wait(timeout=4.2)

    atexit.register(_on_atexit)
