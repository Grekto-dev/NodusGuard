"""Vigias da sessão: arquivos que chegam em Downloads e dispositivos externos conectados."""

from __future__ import annotations

import math
import os
import stat
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from mintsec.user_dirs import user_dirs  # noqa: E402

# Nomes temporários usados por navegadores e gerenciadores enquanto o arquivo ainda chega
_PARTIAL_SUFFIXES = (".part", ".partial", ".crdownload", ".download", ".opdownload", ".aria2", ".tmp", ".!ut", ".!qb")
_SETTLE_SECONDS = 3.0
# Um nome "temporário" não isenta da verificação: só espera mais, caso ainda esteja chegando
_PARTIAL_SETTLE_SECONDS = 60.0
_POLL_SECONDS = 1
_MAX_WATCHED_TREE = 5000
_MAX_WATCHED_FOLDERS = 5000
_MAX_POLL_SHARE = 0.1  # parte do tempo que conferir a fila pode ocupar a interface

_ARRIVAL_EVENTS = {
    Gio.FileMonitorEvent.CREATED,
    Gio.FileMonitorEvent.CHANGED,
    Gio.FileMonitorEvent.CHANGES_DONE_HINT,
    Gio.FileMonitorEvent.MOVED_IN,
    Gio.FileMonitorEvent.RENAMED,
}
_DEPARTURE_EVENTS = {
    Gio.FileMonitorEvent.DELETED,
    Gio.FileMonitorEvent.MOVED_OUT,
    Gio.FileMonitorEvent.RENAMED,
}


def _is_partial(path: str) -> bool:
    name = os.path.basename(path)
    if name.startswith(".") or name.lower().endswith(_PARTIAL_SUFFIXES):
        return True
    # O Firefox reserva o nome final vazio e grava em "<nome>.part"
    return os.path.exists(path + ".part")


def _content_signature(path: str, st: os.stat_result, *, is_dir: bool) -> tuple[int, int]:
    """Muda enquanto o arquivo cresce ou enquanto uma pasta ainda está sendo extraída."""
    if not is_dir:
        return st.st_size, st.st_mtime_ns
    entries, newest = 0, st.st_mtime_ns
    for root, dirs, files in os.walk(path):
        for name in (*dirs, *files):
            try:
                newest = max(newest, os.lstat(os.path.join(root, name)).st_mtime_ns)
            except OSError:
                continue
            entries += 1
            if entries >= _MAX_WATCHED_TREE:
                return entries, newest
    return entries, newest


class DownloadWatcher:
    """Entrega os itens novos da pasta de downloads assim que param de mudar."""

    def __init__(self, on_ready: Callable[[list[str]], bool]) -> None:
        # on_ready devolve False se não puder verificar agora; os itens voltam para a fila
        self._on_ready = on_ready
        self._monitors: dict[str, Any] = {}
        self._pending: dict[str, tuple[float, tuple[int, int] | None]] = {}
        self._poll_id = 0
        self.is_complete = True  # falso se houver mais pastas do que é possível acompanhar

    @property
    def active(self) -> bool:
        return bool(self._monitors)

    def start(self, folders: list[Path] | None = None) -> None:
        for folder in folders if folders is not None else user_dirs("DOWNLOAD"):
            self._watch_tree(str(folder))

    def _watch_tree(self, top: str) -> None:
        """Acompanha a pasta e as subpastas, das mais rasas para as mais fundas."""
        queue = deque([top])
        while queue and len(self._monitors) < _MAX_WATCHED_FOLDERS:
            folder = queue.popleft()
            if folder in self._monitors:
                continue
            try:
                monitor = Gio.File.new_for_path(folder).monitor_directory(Gio.FileMonitorFlags.WATCH_MOVES, None)
                with os.scandir(folder) as entries:
                    queue.extend(e.path for e in entries if e.is_dir(follow_symlinks=False))
            except (GLib.Error, OSError):
                continue
            monitor.connect("changed", self._on_changed)
            self._monitors[folder] = monitor
        if queue:
            self.is_complete = False

    def stop(self) -> None:
        for monitor in self._monitors.values():
            monitor.cancel()
        self._monitors.clear()
        self._pending.clear()
        self.is_complete = True
        if self._poll_id:
            GLib.source_remove(self._poll_id)
            self._poll_id = 0

    def add(self, paths: list[str]) -> None:
        """Põe itens na fila; são entregues quando pararem de mudar."""
        for path in paths:
            self._pending[path] = (time.monotonic(), None)
        if self._pending and not self._poll_id:
            self._poll_id = GLib.timeout_add_seconds(_POLL_SECONDS, self._on_poll)

    def _on_changed(self, _monitor: Any, item: Gio.File, other: Gio.File | None, event: Gio.FileMonitorEvent) -> None:
        source = item.get_path()
        if event in _DEPARTURE_EVENTS and source in self._monitors:
            for folder in [f for f in self._monitors if f == source or f.startswith(f"{source}/")]:
                self._monitors.pop(folder).cancel()
        if event not in _ARRIVAL_EVENTS:
            return
        path = other.get_path() if event == Gio.FileMonitorEvent.RENAMED and other is not None else source
        if path is None:
            return
        if os.path.isdir(path) and not os.path.islink(path):
            self._watch_tree(path)
        # Se a pasta inteira já está na fila, o arquivo será lido com ela
        if not any(str(parent) in self._pending for parent in Path(path).parents):
            self.add([path])

    def _on_poll(self) -> bool:
        now = time.monotonic()
        ready: list[str] = []
        for path, (changed_at, previous) in list(self._pending.items()):
            try:
                st = os.lstat(path)
            except OSError:
                del self._pending[path]
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            if not is_dir and (not stat.S_ISREG(st.st_mode) or st.st_size == 0):
                del self._pending[path]  # nada a ler; se receber conteúdo, um novo evento o traz de volta
                continue
            current = _content_signature(path, st, is_dir=is_dir)
            settle = _PARTIAL_SETTLE_SECONDS if _is_partial(path) else _SETTLE_SECONDS
            if current != previous:
                self._pending[path] = (now, current)
            elif now - changed_at >= settle:
                ready.append(path)
        if ready and self._on_ready(ready):
            for path in ready:
                self._pending.pop(path, None)
        # Uma árvore enorme na fila demora a conferir: espaça as próximas para não prender a interface
        pause = max(_POLL_SECONDS, math.ceil((time.monotonic() - now) / _MAX_POLL_SHARE))
        self._poll_id = GLib.timeout_add_seconds(pause, self._on_poll) if self._pending else 0
        return False


class RemovableMediaWatcher:
    """Informa quando um pendrive ou disco externo é montado."""

    def __init__(self, on_mounted: Callable[[str, str], None]) -> None:
        self._on_mounted = on_mounted
        self._volume_monitor: Any = None
        self._handler_id = 0

    def start(self, volume_monitor: Any = None) -> None:
        if self._handler_id:
            return
        self._volume_monitor = volume_monitor or Gio.VolumeMonitor.get()
        self._handler_id = self._volume_monitor.connect("mount-added", self._on_mount_added)

    def stop(self) -> None:
        if self._handler_id:
            self._volume_monitor.disconnect(self._handler_id)
            self._handler_id = 0

    def _on_mount_added(self, _monitor: Any, mount: Any) -> None:
        drive = mount.get_drive()
        root = mount.get_root()
        path = root.get_path() if root is not None else None
        # Compartilhamentos de rede, celulares e discos internos não têm drive removível
        if drive is None or path is None or not (drive.is_removable() or drive.is_media_removable()):
            return
        self._on_mounted(str(mount.get_name() or os.path.basename(path)), path)
