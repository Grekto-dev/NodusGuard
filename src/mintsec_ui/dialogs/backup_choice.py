"""Janelas para escolher o que copiar, ver o que ocupa espaço e abrir uma cópia guardada."""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from mintsec.backup_plan import (  # noqa: E402
    MAX_EXCLUDED,
    MAX_ROOTS,
    PathChoice,
    UsageReport,
    disk_choice,
    tree_bytes,
)
from mintsec.formatting import display_path  # noqa: E402
from mintsec_ui.a11y import set_accessible  # noqa: E402
from mintsec_ui.choice_tree import ChoiceTree, TreeItem, choice_dialog  # noqa: E402
from mintsec_ui.i18n import format_ui_bytes, tr  # noqa: E402

_VOLUME_PARENTS = ("/media", "/run/media", "/mnt")


def choose_folder(parent: Gtk.Window, title: str) -> str | None:
    chooser = Gtk.FileChooserDialog(title=title, transient_for=parent, action=Gtk.FileChooserAction.SELECT_FOLDER)
    chooser.add_buttons(
        tr("common.cancel"), Gtk.ResponseType.CANCEL, tr("common.select"), Gtk.ResponseType.OK
    )
    path = chooser.get_filename() if chooser.run() == Gtk.ResponseType.OK else None
    chooser.destroy()
    return path


def children_on_disk(folder: str) -> list[str]:
    try:
        with os.scandir(folder) as entries:
            return [entry.path for entry in entries]
    except OSError:
        return []


def _list_disk_folder(folder: str) -> list[TreeItem]:
    items = []
    with os.scandir(folder) as entries:
        for entry in entries:
            is_dir = entry.is_dir()
            name = f"{entry.name} → {os.path.realpath(entry.path)}" if is_dir and entry.is_symlink() else entry.name
            try:
                size = None if is_dir else entry.stat(follow_symlinks=False).st_size
            except OSError:
                size = None
            items.append(TreeItem(entry.path, name, is_dir, size))
    return sorted(items, key=lambda item: (not item.is_dir, item.name.startswith("."), item.name.casefold()))


def _mounted_volumes() -> list[str]:
    """Discos externos montados, onde os gerenciadores de arquivos os colocam."""
    found = []
    for base in _VOLUME_PARENTS:
        for pattern in ("*", "*/*"):
            found += [str(p) for p in Path(base).glob(pattern) if os.path.ismount(p) and os.access(p, os.R_OK)]
    return sorted(set(found))


class SourcePicker:
    """Árvore da pasta pessoal e dos discos para marcar o que entra na cópia."""

    def __init__(self, parent: Gtk.Window, roots: Iterable[str], excluded: Iterable[str]) -> None:
        self.choice = disk_choice(roots, excluded)
        self.dialog, area = choice_dialog(parent, tr("bk.pick_title"), tr("bk.pick_hint"), tr("bk.pick_accept"))
        self.tree = ChoiceTree(
            self.choice,
            title=tr("bk.pick_column"),
            load=_list_disk_folder,
            measure=tree_bytes,
            list_children=children_on_disk,
            on_changed=self._update_summary,
        )
        area.pack_start(self.tree, True, True, 0)
        bottom = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.summary = Gtk.Label(label="", xalign=0.0)
        self.summary.set_line_wrap(True)
        bottom.pack_start(self.summary, True, True, 0)
        other = Gtk.Button(label=tr("bk.pick_other"))
        set_accessible(other, tr("bk.pick_other"), tr("bk.pick_other_desc"))
        other.connect("clicked", self._on_other)
        bottom.pack_start(other, False, False, 0)
        area.pack_start(bottom, False, False, 0)

        home = str(Path.home())
        self._tops: list[str] = []
        self._add_top(home, expand=True)
        for path in [*_mounted_volumes(), *sorted(self.choice.roots)]:
            self._add_top(path)
        self._update_summary()
        self.dialog.show_all()

    def _add_top(self, path: str, *, expand: bool = False) -> None:
        if not any(path == top or path.startswith(top.rstrip("/") + "/") for top in self._tops):
            self._tops.append(path)
            used = shutil.disk_usage(path).used if path != "/" and os.path.ismount(path) else None
            self.tree.add_top(TreeItem(path, path, os.path.isdir(path), used), expand=expand)

    def _on_other(self, *_args: object) -> None:
        path = choose_folder(self.dialog, tr("bk.pick_other"))
        if path:
            self._add_top(path)
            self.choice.include(path, children_on_disk)
            self.tree.refresh()
            self._update_summary()

    def _update_summary(self) -> None:
        roots, excluded = len(self.choice.roots), len(self.choice.excluded)
        too_many = roots > MAX_ROOTS or excluded > MAX_EXCLUDED
        self.dialog.set_response_sensitive(Gtk.ResponseType.OK, bool(roots) and not too_many)
        if not roots:
            self.summary.set_text(tr("bk.pick_none"))
        elif too_many:
            self.summary.set_text(tr("bk.pick_too_many", roots=MAX_ROOTS, excluded=MAX_EXCLUDED))
        else:
            self.summary.set_text(tr("bk.pick_summary", count=roots, excluded=excluded))

    def run(self) -> tuple[list[str], list[str]] | None:
        """Itens marcados e, dentro deles, os desmarcados; None se o usuário desistir."""
        accepted = self.dialog.run() == Gtk.ResponseType.OK
        self.tree.stop()
        self.dialog.destroy()
        return (sorted(self.choice.roots), sorted(self.choice.excluded)) if accepted else None


class CopyBrowser:
    """Mostra o que há dentro de uma cópia e deixa marcar o que recuperar."""

    def __init__(self, parent: Gtk.Window, snapshot: Any, title: str, list_folder: Callable[[str], list[dict]]) -> None:
        self.choice = PathChoice([], splits=True)

        def _load(folder: str) -> list[TreeItem]:
            return [
                TreeItem(item["path"], item["name"], item["type"] == "dir", item["size"])
                for item in list_folder(folder)
            ]

        self.dialog, area = choice_dialog(parent, title, tr("bk.browse_hint"), tr("bk.browse_accept"))
        self.tree = ChoiceTree(
            self.choice, title=tr("bk.browse_column"), load=_load, on_changed=self._update_accept
        )
        for path in snapshot.paths:
            self.tree.add_top(TreeItem(path, path, True), expand=len(snapshot.paths) == 1)
        area.pack_start(self.tree, True, True, 0)
        self._update_accept()
        self.dialog.show_all()

    def _update_accept(self) -> None:
        self.dialog.set_response_sensitive(Gtk.ResponseType.OK, bool(self.choice.roots))

    def run(self) -> list[str] | None:
        accepted = self.dialog.run() == Gtk.ResponseType.OK
        self.tree.stop()
        self.dialog.destroy()
        return sorted(self.choice.roots) if accepted else None


class UsageDialog:
    """O que mais ocupa espaço na seleção, com a opção de deixar cada item de fora."""

    def __init__(self, parent: Gtk.Window, report: UsageReport) -> None:
        self.paths: set[str] = set()
        self.types: set[str] = set()
        self.dialog, area = choice_dialog(parent, tr("bk.usage_title"), tr("bk.usage_hint"), tr("bk.usage_accept"))
        total = Gtk.Label(
            label=tr("bk.usage_total", size=format_ui_bytes(report.total_bytes), files=report.files), xalign=0.0
        )
        total.get_style_context().add_class("mintsec-section-title")
        area.pack_start(total, False, False, 0)
        notes = []
        if report.left_out_files:
            notes.append(
                tr("bk.usage_left_out", size=format_ui_bytes(report.left_out_bytes), files=report.left_out_files)
            )
        if report.unreadable:
            notes.append(tr("bk.usage_unreadable", count=report.unreadable))
        if report.other_disks:
            notes.append(tr("bk.other_disks", folders=", ".join(map(display_path, report.other_disks))))
        if notes:
            label = Gtk.Label(label=" ".join(notes), xalign=0.0)
            label.set_line_wrap(True)
            label.get_style_context().add_class("mintsec-muted")
            area.pack_start(label, False, False, 0)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.rows.set_margin_end(12)
        scroll.add(self.rows)
        area.pack_start(scroll, True, True, 0)

        whole = max(1, report.total_bytes)
        self._add_heading(tr("bk.usage_types"))
        for name, size in sorted(report.by_type.items(), key=lambda item: -item[1]):
            target = None if name == "other" else (self.types, name)
            self._add_row(tr(f"bk.type_{name}"), size, whole, target)
        self._add_heading(tr("bk.usage_folders"))
        for path, size in report.largest_folders:
            self._add_row(display_path(path), size, whole, (self.paths, path))
        self._add_heading(tr("bk.usage_files"))
        for path, size in report.largest_files:
            self._add_row(display_path(path), size, whole, (self.paths, path))
        self.dialog.show_all()

    def _add_heading(self, text: str) -> None:
        label = Gtk.Label(label=text, xalign=0.0)
        label.get_style_context().add_class("mintsec-subtitle")
        label.set_margin_top(8)
        self.rows.pack_start(label, False, False, 0)

    def _add_row(self, text: str, size: int, whole: int, target: tuple[set[str], str] | None) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        label = Gtk.Label(label=text, xalign=0.0)
        label.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        label.set_tooltip_text(text)
        row.pack_start(label, True, True, 0)
        bar = Gtk.ProgressBar()
        bar.set_fraction(min(1.0, size / whole))
        bar.set_valign(Gtk.Align.CENTER)
        bar.set_size_request(110, -1)
        row.pack_start(bar, False, False, 0)
        amount = Gtk.Label(label=format_ui_bytes(size), xalign=1.0)
        amount.set_width_chars(11)
        row.pack_start(amount, False, False, 0)
        check = Gtk.CheckButton(label=tr("bk.usage_leave_out"))
        check.set_sensitive(target is not None)
        set_accessible(check, f"{tr('bk.usage_leave_out')}: {text}", tr("bk.usage_hint"))
        if target is not None:
            chosen, value = target
            check.connect("toggled", lambda c: chosen.add(value) if c.get_active() else chosen.discard(value))
        row.pack_start(check, False, False, 0)
        self.rows.pack_start(row, False, False, 0)

    def run(self) -> tuple[set[str], set[str]] | None:
        """Itens e tipos de arquivo a deixar de fora; None se o usuário desistir."""
        accepted = self.dialog.run() == Gtk.ResponseType.OK
        self.dialog.destroy()
        return (self.paths, self.types) if accepted else None


def ask_copy_name(parent: Gtk.Window, current: str) -> str | None:
    """Nome para reconhecer a cópia; vazio retira o nome."""
    dialog, area = choice_dialog(parent, tr("bk.name_title"), tr("bk.name_hint"), tr("common.save"))
    dialog.set_default_size(440, -1)
    dialog.set_default_response(Gtk.ResponseType.OK)
    entry = Gtk.Entry(text=current)
    entry.set_max_length(60)
    entry.set_activates_default(True)
    set_accessible(entry, tr("bk.name_title"), tr("bk.name_hint"))
    area.pack_start(entry, False, False, 0)
    dialog.show_all()
    name = entry.get_text() if dialog.run() == Gtk.ResponseType.OK else None
    dialog.destroy()
    return name
