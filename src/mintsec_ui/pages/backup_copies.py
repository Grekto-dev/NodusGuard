"""Cópias guardadas: abrir, recuperar, fixar, dar nome, medir e apagar."""

from __future__ import annotations

from typing import Any, Protocol

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from mintsec.formatting import display_path  # noqa: E402
from mintsec_ui.a11y import set_accessible  # noqa: E402
from mintsec_ui.i18n import format_ui_bytes, format_ui_datetime, tr  # noqa: E402
from mintsec_ui.widgets import clear_container, make_pill  # noqa: E402

_TOOLBAR = ("load", "measure", "clean", "optimize", "delete")
_ROW_ACTIONS = ("open", "restore", "pin", "name")


class CopyHandlers(Protocol):
    """O que a lista pede à página de recuperação."""

    def on_copies_action(self, action: str, snapshots: list[Any]) -> None: ...


class CopiesPanel(Gtk.Box):
    """Lista da mais nova para a mais antiga; as ações são executadas por ``on_copies_action``."""

    def __init__(self, handlers: CopyHandlers) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._handlers = handlers
        self._snapshots: list[Any] | None = None
        self._sizes: dict[str, int] = {}
        self._can_change = True
        self._busy = False
        self._had_focus = False
        self._selected: set[str] = set()

        self.hint = Gtk.Label(label="", xalign=0.0)
        self.hint.set_line_wrap(True)
        self.hint.get_style_context().add_class("mintsec-muted")
        self.pack_start(self.hint, False, False, 0)
        bar = Gtk.FlowBox()
        bar.set_selection_mode(Gtk.SelectionMode.NONE)
        bar.set_max_children_per_line(len(_TOOLBAR))
        self.buttons: dict[str, Gtk.Button] = {}
        for action in _TOOLBAR:
            button = Gtk.Button(label="")
            button.get_style_context().add_class("destructive-action" if action == "delete" else "mintsec-ghost-btn")
            button.connect("clicked", lambda _b, name=action: self._handlers.on_copies_action(name, self.selected()))
            bar.add(button)
            self.buttons[action] = button
        self.pack_start(bar, False, False, 0)
        self.rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.pack_start(self.rows, False, False, 0)
        self.apply_language()

    @property
    def is_loaded(self) -> bool:
        return self._snapshots is not None

    def apply_language(self) -> None:
        for action, button in self.buttons.items():
            button.set_label(tr(f"bk.copies_{action}"))
            set_accessible(button, tr(f"bk.copies_{action}"), tr(f"bk.copies_{action}_desc"))
            button.set_tooltip_text(tr(f"bk.copies_{action}_desc"))
        self._render()

    def show_copies(self, snapshots: list[Any] | None, *, can_change: bool) -> None:
        """Mostra as cópias; None volta ao estado inicial, como ao trocar de destino."""
        self._snapshots, self._can_change = snapshots, can_change
        known = {s.snapshot_id for s in snapshots or []}
        self._selected &= known
        # Apagar uma cópia muda quanto as outras ocupam sozinhas
        self._sizes = self._sizes if known == set(self._sizes) else {}
        self._render()

    def show_sizes(self, sizes: dict[str, int]) -> None:
        self._sizes = sizes
        self._render()

    def set_busy(self, busy: bool) -> None:
        if busy and not self._busy:
            window = self.get_toplevel()
            focus = window.get_focus() if isinstance(window, Gtk.Window) else None
            self._had_focus = focus is not None and focus.is_ancestor(self)
        self._busy = busy
        self.rows.set_sensitive(not busy)
        self._update_buttons()
        if not busy and self._had_focus:  # a lista é refeita: sem isto, o teclado voltaria ao início da janela
            self._had_focus = False
            self.buttons["load"].grab_focus()

    def selected(self) -> list[Any]:
        return [s for s in self._snapshots or [] if s.snapshot_id in self._selected]

    def _update_buttons(self) -> None:
        copies = self._snapshots or []
        allowed = {
            "load": True,
            "measure": bool(copies),
            "clean": bool(copies) and self._can_change,
            "optimize": self.is_loaded and self._can_change,
            "delete": bool(self._selected) and self._can_change,
        }
        for action, button in self.buttons.items():
            button.set_sensitive(allowed[action] and not self._busy)

    def _render(self) -> None:
        clear_container(self.rows)
        copies = self._snapshots
        if copies is None:
            self.hint.set_text(tr("bk.copies_locked"))
        elif not copies:
            self.hint.set_text(tr("rec.restore_empty_msg"))
        else:
            self.hint.set_text(tr("bk.copies_hint" if self._can_change else "bk.copies_append_only"))
        latest = next((s.snapshot_id for s in reversed(copies or []) if s.ours), None)
        for snapshot in reversed(copies or []):
            self.rows.pack_start(self._row(snapshot, snapshot.snapshot_id == latest), False, False, 0)
        self.rows.show_all()
        self._update_buttons()

    def _row(self, snapshot: Any, is_latest: bool) -> Gtk.Box:
        when = format_ui_datetime(snapshot.created_at)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        check = Gtk.CheckButton()
        check.set_active(snapshot.snapshot_id in self._selected)
        check.set_sensitive(self._can_change and not snapshot.pinned)
        set_accessible(check, tr("bk.copy_select", ts=when), tr("bk.copies_delete_desc"))
        check.connect("toggled", self._on_selected, snapshot.snapshot_id)
        row.pack_start(check, False, False, 0)

        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label=f"{snapshot.name}  ·  {when}" if snapshot.name else when, xalign=0.0)
        title.get_style_context().add_class("mintsec-subtitle")
        title.set_ellipsize(Pango.EllipsizeMode.END)
        title.set_width_chars(min(34, len(title.get_text())))
        title.set_tooltip_text(title.get_text())
        head.pack_start(title, False, False, 0)
        if is_latest:
            head.pack_start(make_pill(tr("bk.copy_latest"), tone="ok"), False, False, 0)
        if snapshot.pinned:
            head.pack_start(make_pill(tr("bk.copy_pinned"), tone="neutral"), False, False, 0)
        if not snapshot.ours:
            head.pack_start(make_pill(tr("bk.copy_from", host=snapshot.hostname), tone="warn"), False, False, 0)
        text.pack_start(head, False, False, 0)
        details = ", ".join(map(display_path, snapshot.paths))
        if snapshot.snapshot_id in self._sizes:
            size = format_ui_bytes(self._sizes[snapshot.snapshot_id])
            details = f"{tr('bk.copy_own_size', size=size)}  ·  {details}"
        label = Gtk.Label(label=details, xalign=0.0)
        label.set_line_wrap(True)
        label.get_style_context().add_class("mintsec-muted")
        text.pack_start(label, False, False, 0)
        row.pack_start(text, True, True, 0)

        for action in _ROW_ACTIONS:
            if action in ("pin", "name") and not self._can_change:
                continue
            key = "bk.copy_unpin" if action == "pin" and snapshot.pinned else f"bk.copy_{action}"
            button = Gtk.Button(label=tr(key))
            button.set_valign(Gtk.Align.CENTER)
            button.get_style_context().add_class("mintsec-ghost-btn")
            button.set_tooltip_text(tr(f"{key}_desc"))
            set_accessible(button, f"{tr(key)}: {when}", tr(f"{key}_desc"))
            button.connect("clicked", lambda _b, name=action: self._handlers.on_copies_action(name, [snapshot]))
            row.pack_start(button, False, False, 0)
        return row

    def _on_selected(self, check: Gtk.CheckButton, snapshot_id: str) -> None:
        (self._selected.add if check.get_active() else self._selected.discard)(snapshot_id)
        self._update_buttons()
