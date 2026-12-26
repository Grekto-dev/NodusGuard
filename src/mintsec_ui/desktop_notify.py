"""Avisos na área de trabalho, enviados pelo próprio aplicativo."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from mintsec.config import ConfigStore  # noqa: E402

_BUS_NAME = "org.freedesktop.Notifications"
_BUS_PATH = "/org/freedesktop/Notifications"
_CALL_TIMEOUT_MS = 5000

Action = tuple[str, Callable[[], None]]


class DesktopNotifier:
    """Envia avisos pelo padrão freedesktop, respeitando Não perturbe, modo jogo e pausa."""

    def __init__(self, config_store: ConfigStore, *, connection: Any = None) -> None:
        self._config_store = config_store
        self._bus = connection
        self._signal_id = 0
        self._shown: dict[str, int] = {}  # assunto -> aviso ainda na tela
        self._actions: dict[int, dict[str, Callable[[], None]]] = {}

    def is_suppressed(self) -> bool:
        cfg = self._config_store.load()
        return cfg.do_not_disturb or cfg.game_mode or cfg.is_protection_paused_now()

    def _connect(self) -> Any:
        if self._bus is None:
            self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        if not self._signal_id:
            self._signal_id = self._bus.signal_subscribe(
                _BUS_NAME, _BUS_NAME, None, _BUS_PATH, None, Gio.DBusSignalFlags.NONE, self._on_signal
            )
        return self._bus

    def send(
        self,
        *,
        subject: str,
        title: str,
        body: str,
        actions: dict[str, Action] | None = None,
        critical: bool = False,
        urgent: bool = False,
    ) -> bool:
        """Mostra o aviso; com o agrupamento ligado, substitui o anterior do mesmo assunto.

        ``urgent`` ignora o Não perturbe: é só para perda de dados em andamento.
        """
        if not urgent and self.is_suppressed():
            return False
        grouped = self._config_store.load().notifications_grouped
        buttons = [part for key, (label, _cb) in (actions or {}).items() for part in (key, label)]
        payload = GLib.Variant(
            "(susssasa{sv}i)",
            (
                "NodusGuard",
                self._shown.get(subject, 0) if grouped else 0,
                "nodusguard",
                title,
                GLib.markup_escape_text(body),
                buttons,
                {
                    "urgency": GLib.Variant("y", 2 if critical else 1),
                    "desktop-entry": GLib.Variant("s", "nodusguard"),
                },
                0 if critical else -1,
            ),
        )
        try:
            reply = self._connect().call_sync(
                _BUS_NAME,
                _BUS_PATH,
                _BUS_NAME,
                "Notify",
                payload,
                GLib.VariantType("(u)"),
                Gio.DBusCallFlags.NONE,
                _CALL_TIMEOUT_MS,
                None,
            )
        except GLib.Error:
            return False
        notification_id = int(reply.unpack()[0])
        self._shown[subject] = notification_id
        self._actions[notification_id] = {key: cb for key, (_label, cb) in (actions or {}).items()}
        return True

    def _on_signal(
        self, _bus: Any, _sender: str, _path: str, _iface: str, signal: str, params: GLib.Variant, *_: Any
    ) -> None:
        if signal == "ActionInvoked":
            notification_id, key = params.unpack()
            callback = self._actions.get(notification_id, {}).get(key)
            if callback is not None:
                callback()
        elif signal == "NotificationClosed":
            notification_id = params.unpack()[0]
            self._actions.pop(notification_id, None)
            self._shown = {k: v for k, v in self._shown.items() if v != notification_id}

    def close(self) -> None:
        if self._signal_id and self._bus is not None:
            self._bus.signal_unsubscribe(self._signal_id)
            self._signal_id = 0
        self._actions.clear()
