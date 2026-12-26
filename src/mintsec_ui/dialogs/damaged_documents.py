"""Decisão sobre documentos que viraram dados ilegíveis."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from mintsec.contracts import PendingDecision  # noqa: E402
from mintsec.formatting import display_path  # noqa: E402
from mintsec_ui.a11y import set_accessible  # noqa: E402
from mintsec_ui.i18n import localize_text, tr  # noqa: E402

_MAX_FILES_SHOWN = 8


class DamagedDocumentsDialog(Gtk.Dialog):
    """Mostra o que mudou e devolve em ``choice`` a decisão: "pause", "recover", "mine", "solved" ou "later"."""

    def __init__(self, parent: Gtk.Window | None, decision: PendingDecision, *, can_pause: bool) -> None:
        super().__init__(title=localize_text(decision.title), transient_for=parent, modal=True)
        self.choice = "later"
        self.buttons: dict[str, Gtk.Button] = {}
        self.get_style_context().add_class("mintsec-dialog")
        self.set_default_size(540, -1)
        area = self.get_content_area()
        area.set_spacing(12)
        for side in ("top", "bottom", "start", "end"):
            getattr(area, f"set_margin_{side}")(16)

        holds_backup = decision.kind == "backup_held"
        self._add_text(area, localize_text(decision.title), "mintsec-title")
        self._add_text(area, localize_text(decision.summary), "mintsec-muted")
        if not holds_backup:
            self._add_text(area, tr("damage.program", app=localize_text(decision.app_name)), "mintsec-muted")

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        card.get_style_context().add_class("mintsec-card")
        self._add_text(card, localize_text(decision.evidence), "mintsec-subtitle")
        for path in decision.affected_paths[:_MAX_FILES_SHOWN]:
            self._add_text(card, f"• {display_path(path)}", "mintsec-muted")
        total = max(int(decision.metadata.get("total") or 0), len(decision.affected_paths))
        hidden = total - min(len(decision.affected_paths), _MAX_FILES_SHOWN)
        if hidden > 0:
            self._add_text(card, tr("bk.and_more", count=hidden), "mintsec-muted")
        area.pack_start(card, False, False, 0)

        if can_pause:
            self._add_button(area, "pause", tr("damage.pause"), tr("damage.pause_desc"))
        self._add_button(area, "recover", tr("damage.recover"), tr("damage.recover_desc"))
        mine = "damage.mine_backup" if holds_backup else "damage.mine"
        self._add_button(area, "mine", tr(mine), tr(f"{mine}_desc"))
        if not holds_backup:
            self._add_button(area, "solved", tr("damage.solved"), tr("damage.solved_desc"))
        self._add_button(area, "later", tr("damage.later"), tr("damage.later_desc"))
        self.show_all()
        next(iter(self.buttons.values())).grab_focus()

    @staticmethod
    def _add_text(box: Gtk.Box, text: str, style: str) -> None:
        label = Gtk.Label(label=text, xalign=0.0)
        label.set_line_wrap(True)
        label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)  # um caminho longo não tem espaços onde quebrar
        label.get_style_context().add_class(style)
        box.pack_start(label, False, False, 0)

    def _add_button(self, area: Gtk.Box, choice: str, label: str, description: str) -> None:
        button = Gtk.Button(label=label)
        button.set_tooltip_text(description)
        set_accessible(button, label, description)
        button.connect("clicked", self._on_choice, choice)
        area.pack_start(button, False, False, 0)
        self.buttons[choice] = button

    def _on_choice(self, _button: Gtk.Button, choice: str) -> None:
        self.choice = choice
        self.response(Gtk.ResponseType.OK)
