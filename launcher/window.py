"""Small control window: starts the server, opens the browser, restarts and stops."""

from __future__ import annotations

import ctypes
import os
import queue
import threading
import tkinter as tk
import webbrowser
from tkinter import messagebox

from launcher.server import LauncherError, StreamlitServer, running_instance_url
from src.i18n import t

BG, PANEL, TEXT, MUTED = "#060606", "#0D0D0D", "#F5F5F5", "#8A8A8A"
RED, RED_DARK = "#EF4444", "#DC2626"


def system_lang() -> str:
    if os.name != "nt":
        return "en"
    russian = 0x19  # primary language id
    return "ru" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == russian else "en"


def acquire_single_instance() -> bool:
    """True for the first launcher. The mutex lives until this process exits."""
    if os.name != "nt":
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW(None, False, "Local\\ShadowCutADLauncher")
    already_exists = 183
    return ctypes.get_last_error() != already_exists


class LauncherWindow:
    def __init__(self, lang: str) -> None:
        self.lang = lang
        self.server = StreamlitServer()
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.busy = False
        self.online = False
        self.tab_url: str | None = None  # an open tab reconnects by itself after a restart

        self.root = tk.Tk()
        self.root.title("ShadowCut-AD")
        self.root.configure(bg=BG, padx=20, pady=16)
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self.close)

        tk.Label(
            self.root, text="ShadowCut-AD", bg=BG, fg=RED, font=("Segoe UI Semibold", 16)
        ).pack(anchor="w")
        self.status = tk.Label(
            self.root, bg=BG, fg=TEXT, font=("Segoe UI", 10), justify="left",
            anchor="w", wraplength=400,
        )  # fmt: skip
        self.status.pack(fill="x", pady=(6, 12))

        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x")
        self.open_btn = self._button(row, "launcher_open", self.open_browser, primary=True)
        self.restart_btn = self._button(row, "launcher_restart", self.restart)
        self.stop_btn = self._button(row, "launcher_stop", self.stop)
        self._button(row, "launcher_log", self.open_log)

        tk.Label(
            self.root, text=t(lang, "launcher_hint"), bg=BG, fg=MUTED, font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(12, 0))

        self.restart()
        self.root.after(100, self._poll)

    def _button(self, parent: tk.Frame, key: str, command, primary: bool = False) -> tk.Button:
        button = tk.Button(
            parent, text=t(self.lang, key), command=command,
            bg=RED_DARK if primary else PANEL, fg=TEXT,
            activebackground=RED, activeforeground=TEXT, disabledforeground=MUTED,
            relief="flat", borderwidth=0, padx=12, pady=6, font=("Segoe UI", 9),
        )  # fmt: skip
        button.pack(side="left", padx=(0, 8))
        return button

    def _show(self, text: str, color: str = TEXT) -> None:
        self.status.config(text=text, fg=color)
        idle = "disabled" if self.busy else "normal"
        self.restart_btn.config(state=idle)
        self.open_btn.config(state="normal" if self.online and not self.busy else "disabled")
        self.stop_btn.config(state="normal" if self.online and not self.busy else "disabled")

    def _run(self, work, event: str) -> None:
        """Run blocking work off the UI thread; only _poll touches widgets."""

        def target() -> None:
            try:
                self.events.put((event, work()))
            except LauncherError as exc:
                self.events.put(("error", t(self.lang, exc.key, **exc.params)))
            except Exception as exc:  # a silent pythonw crash would leave the window stuck
                self.events.put(("error", t(self.lang, "launcher_err_spawn", exc=exc)))

        self.busy = True
        threading.Thread(target=target, daemon=True).start()

    def restart(self) -> None:
        def work() -> str:
            self.server.stop()
            return self.server.start()

        self._run(work, "started")
        self._show(t(self.lang, "launcher_starting"))

    def stop(self) -> None:
        self._run(self.server.stop, "stopped")
        self._show(t(self.lang, "launcher_stopping"))

    def _poll(self) -> None:
        try:
            event, payload = self.events.get_nowait()
        except queue.Empty:
            if self.online and not self.busy and not self.server.running:
                self.online = False
                self._show(t(self.lang, "launcher_err_exited"), RED)
        else:
            self.busy = False
            self.online = event == "started"
            if event == "started":
                self._show(t(self.lang, "launcher_running", url=payload))
                if payload != self.tab_url:
                    self.open_browser()
            elif event == "stopped":
                self.tab_url = None
                self._show(t(self.lang, "launcher_stopped"))
            else:
                self._show(str(payload), RED)
        self.root.after(300, self._poll)

    def open_browser(self) -> None:
        if open_url(self.server.url):
            self.tab_url = self.server.url
        else:
            self._show(t(self.lang, "launcher_err_browser", url=self.server.url), RED)

    def open_log(self) -> None:
        try:
            os.startfile(self.server.log_path)
        except (AttributeError, OSError):
            messagebox.showinfo("ShadowCut-AD", str(self.server.log_path))

    def close(self) -> None:
        self.root.withdraw()
        self.server.close()
        self.root.destroy()


def open_url(url: str) -> bool:
    try:
        return webbrowser.open(url)
    except (webbrowser.Error, OSError):
        return False


def main() -> None:
    lang = system_lang()
    if os.name == "nt":
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # crisp text on scaled displays
    if acquire_single_instance():
        LauncherWindow(lang).root.mainloop()
        return
    url = running_instance_url()
    if url is None or not open_url(url):
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("ShadowCut-AD", t(lang, "launcher_already"))
        root.destroy()


if __name__ == "__main__":
    main()
