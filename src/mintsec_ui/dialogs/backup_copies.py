"""Diálogos das cópias pessoais: senha do destino e lista de cópias guardadas."""

from __future__ import annotations

from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

from mintsec.formatting import format_error_message  # noqa: E402
from mintsec_ui.a11y import relate_label, set_accessible  # noqa: E402
from mintsec_ui.i18n import format_ui_datetime, localize_text, tr  # noqa: E402

MIN_PASSWORD_LENGTH = 8


def password_problem(password: str, repeated: str | None) -> str | None:
    """Motivo para recusar a senha, ou None. ``repeated`` só existe ao criar o destino."""
    if repeated is None:
        return None if password else tr("bk.pw_empty")
    if len(password) < MIN_PASSWORD_LENGTH:
        return tr("bk.pw_short", count=MIN_PASSWORD_LENGTH)
    return None if password == repeated else tr("bk.pw_mismatch")


def ask_backup_password(parent: Gtk.Window, *, title: str, creating: bool) -> str | None:
    """Pede a senha; ao criar o destino, pede duas vezes e avisa que ela não tem recuperação."""
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.get_style_context().add_class("mintsec-dialog")
    dialog.set_default_size(440, -1)
    for label, response in ((tr("common.cancel"), Gtk.ResponseType.CANCEL), (tr("common.continue"), Gtk.ResponseType.OK)):
        button = dialog.add_button(label, response)
        set_accessible(button, label, label)
    button.get_style_context().add_class("suggested-action")
    dialog.set_default_response(Gtk.ResponseType.OK)

    area = dialog.get_content_area()
    area.set_spacing(8)
    area.set_border_width(14)

    def _entry(caption: str) -> Gtk.Entry:
        label = Gtk.Label(label=caption, xalign=0.0)
        entry = Gtk.Entry()
        entry.set_visibility(False)
        entry.set_activates_default(True)
        relate_label(label, entry)
        set_accessible(entry, caption, tr("rec.pw_desc"))
        area.pack_start(label, False, False, 0)
        area.pack_start(entry, False, False, 0)
        return entry

    if creating:
        warning = Gtk.Label(label=tr("bk.pw_create_warning"), xalign=0.0)
        warning.set_line_wrap(True)
        warning.set_max_width_chars(56)
        area.pack_start(warning, False, False, 0)
    first = _entry(tr("rec.pw_label"))
    second = _entry(tr("bk.pw_repeat")) if creating else None
    problem_lbl = Gtk.Label(label="", xalign=0.0)
    problem_lbl.set_line_wrap(True)
    problem_lbl.get_style_context().add_class("mintsec-muted")
    area.pack_start(problem_lbl, False, False, 0)
    dialog.show_all()
    try:
        while dialog.run() == Gtk.ResponseType.OK:
            password = first.get_text()
            problem = password_problem(password, second.get_text() if second is not None else None)
            if problem is None:
                return password
            problem_lbl.set_text(problem)
        return None
    finally:
        dialog.destroy()


class BackupCopiesDialog(Gtk.Dialog):
    """Lista as cópias, da mais nova para a mais antiga. A escolha sai em ``choice``."""

    def __init__(self, parent: Gtk.Window, snapshots: list[Any], *, can_delete: bool) -> None:
        super().__init__(title=tr("bk.copies_title"), transient_for=parent, modal=True)
        self.choice: tuple[str, Any] | None = None
        self.get_style_context().add_class("mintsec-dialog")
        self.set_default_size(620, 420)
        close = self.add_button(tr("common.close"), Gtk.ResponseType.CLOSE)
        set_accessible(close, tr("common.close"), tr("common.close"))

        area = self.get_content_area()
        area.set_border_width(12)
        area.set_spacing(8)
        hint = Gtk.Label(label=tr("bk.copies_hint") if can_delete else tr("bk.copies_append_only"), xalign=0.0)
        hint.set_line_wrap(True)
        hint.get_style_context().add_class("mintsec-muted")
        area.pack_start(hint, False, False, 0)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        scroll.add(self.rows)
        area.pack_start(scroll, True, True, 0)

        for snapshot in reversed(snapshots):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            when = format_ui_datetime(snapshot.created_at)
            title = when if snapshot.ours else tr("bk.copy_other", ts=when, host=snapshot.hostname)
            text = Gtk.Label(label=f"{title}\n{', '.join(snapshot.paths)}", xalign=0.0)
            text.set_line_wrap(True)
            row.pack_start(text, True, True, 0)
            actions = [("restore", tr("bk.copy_restore"), "mintsec-ghost-btn")]
            if can_delete:
                actions.append(("delete", tr("bk.copy_delete"), "destructive-action"))
            for action, label, css in actions:
                button = Gtk.Button(label=label)
                button.set_valign(Gtk.Align.CENTER)
                button.get_style_context().add_class(css)
                set_accessible(button, f"{label}: {when}", label)
                button.connect("clicked", self._on_choose, action, snapshot)
                row.pack_start(button, False, False, 0)
            self.rows.pack_start(row, False, False, 0)
        self.show_all()

    def _on_choose(self, _button: Gtk.Button, action: str, snapshot: Any) -> None:
        self.choice = (action, snapshot)
        self.response(Gtk.ResponseType.OK)


def explain_backup_error(error: Exception) -> str:
    return localize_text(format_error_message(error))
