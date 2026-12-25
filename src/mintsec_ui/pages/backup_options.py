"""Opções das cópias pessoais: o que copiar, quanto espaço usar e quando copiar."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

from mintsec_ui.a11y import relate_label, set_accessible  # noqa: E402
from mintsec_ui.i18n import tr  # noqa: E402
from mintsec_ui.widgets import clear_container  # noqa: E402

LIMITS_GB = (5, 10, 20, 50, 100, 250, 500, 0)  # 0 = até o espaço livre
MAX_FILE_MB = (0, 100, 500, 1024, 4096)
SCHEDULE_DAYS = (1, 3, 7, 30)
RETENTIONS = ("minimal", "balanced", "long")


class BackupOptions(Gtk.Box):
    """Cada mudança é aplicada na hora por ``on_change(opção=valor)``."""

    def __init__(self, on_change: Callable[..., None], on_auto_toggled: Callable[[bool], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._on_change = on_change
        self._on_auto_toggled = on_auto_toggled
        self._config: dict[str, Any] = {}
        self._sources: list[str] = []
        self._loading = False
        self._captions: list[tuple[str, Gtk.Label]] = []

        folders_lbl = Gtk.Label(label="", xalign=0.0)
        folders_lbl.get_style_context().add_class("mintsec-subtitle")
        self._captions.append(("bk.folders", folders_lbl))
        self.pack_start(folders_lbl, False, False, 0)
        self.folders_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.pack_start(self.folders_box, False, False, 0)
        self.add_folder_btn = Gtk.Button(label="")
        self.add_folder_btn.get_style_context().add_class("mintsec-ghost-btn")
        self.add_folder_btn.set_halign(Gtk.Align.START)
        self.add_folder_btn.connect("clicked", self._on_add_folder)
        self.pack_start(self.add_folder_btn, False, False, 0)

        self.limit_combo = self._add_combo("bk.limit", "limit_gb")
        self.retention_combo = self._add_combo("bk.retention", "retention")
        self.max_file_combo = self._add_combo("bk.max_file", "max_file_mb")
        self.skip_switch = self._add_switch("bk.skip", lambda active: self._on_change(skip_rebuildable=active))
        self.auto_switch = self._add_switch("bk.auto", self._on_auto_toggled)
        self.schedule_combo = self._add_combo("bk.schedule", "schedule_days")
        self.apply_language()

    # --- Montagem ---

    def _add_row(self, key: str, control: Gtk.Widget) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        for caption_key, css in ((key, "mintsec-subtitle"), (f"{key}_desc", "mintsec-muted")):
            label = Gtk.Label(label="", xalign=0.0)
            label.set_line_wrap(True)
            label.get_style_context().add_class(css)
            text.pack_start(label, False, False, 0)
            self._captions.append((caption_key, label))
            if caption_key == key:
                relate_label(label, control)
        control.set_valign(Gtk.Align.CENTER)
        row.pack_start(text, True, True, 0)
        row.pack_start(control, False, False, 0)
        self.pack_start(row, False, False, 2)

    def _add_combo(self, key: str, option: str) -> Gtk.ComboBoxText:
        combo = Gtk.ComboBoxText()

        def _changed(widget: Gtk.ComboBoxText) -> None:
            value = widget.get_active_id()
            if not self._loading and value is not None:
                self._on_change(**{option: value if option == "retention" else int(value)})

        def _ignore_wheel(widget: Gtk.ComboBoxText, _event: Any) -> bool:
            # Rolar a página não pode trocar, sem querer, quantas cópias são mantidas
            widget.stop_emission_by_name("scroll-event")
            return False

        combo.connect("changed", _changed)
        combo.connect("scroll-event", _ignore_wheel)
        self._add_row(key, combo)
        return combo

    def _add_switch(self, key: str, callback: Callable[[bool], None]) -> Gtk.Switch:
        switch = Gtk.Switch()

        def _toggled(widget: Gtk.Switch, _param: Any) -> None:
            if not self._loading:
                callback(widget.get_active())

        switch.connect("notify::active", _toggled)
        self._add_row(key, switch)
        return switch

    def apply_language(self) -> None:
        for key, label in self._captions:
            label.set_text(tr(key))
        self.add_folder_btn.set_label(tr("bk.add_folder"))
        set_accessible(self.add_folder_btn, tr("bk.add_folder"), tr("bk.folders"))
        for key, control in (
            ("bk.limit", self.limit_combo),
            ("bk.retention", self.retention_combo),
            ("bk.max_file", self.max_file_combo),
            ("bk.skip", self.skip_switch),
            ("bk.auto", self.auto_switch),
            ("bk.schedule", self.schedule_combo),
        ):
            set_accessible(control, tr(key), tr(f"{key}_desc"))
        self.load(self._config, self._sources)

    # --- Valores ---

    def load(self, config: dict[str, Any], sources: list[str]) -> None:
        """Mostra os valores salvos sem disparar gravações."""
        self._config, self._sources = dict(config), list(sources)
        self._loading = True
        try:
            self._fill(
                self.limit_combo,
                LIMITS_GB,
                int(config.get("limit_gb") or 0),
                lambda gb: tr("bk.limit_value", gb=gb) if gb else tr("bk.limit_none"),
            )
            self._fill(
                self.max_file_combo,
                MAX_FILE_MB,
                int(config.get("max_file_mb") or 0),
                lambda mb: (f"{mb // 1024} GiB" if mb >= 1024 else f"{mb} MiB") if mb else tr("bk.max_file_none"),
            )
            self._fill(
                self.schedule_combo,
                SCHEDULE_DAYS,
                int(config.get("schedule_days") or 7),
                lambda days: tr("bk.schedule_day") if days == 1 else tr("bk.schedule_days", days=days),
            )
            self._fill(
                self.retention_combo,
                RETENTIONS,
                config.get("retention") or "balanced",
                lambda name: tr(f"bk.retention_{name}"),
            )
            self.skip_switch.set_active(bool(config.get("skip_rebuildable", True)))
            self.auto_switch.set_active(bool(config.get("enabled") and config.get("password_saved")))
            self._show_folders()
        finally:
            self._loading = False

    @staticmethod
    def _fill(combo: Gtk.ComboBoxText, values: tuple, current: Any, label: Callable[[Any], str]) -> None:
        combo.remove_all()
        for value in values if current in values else (*values, current):
            combo.append(str(value), label(value))
        combo.set_active_id(str(current))

    def _show_folders(self) -> None:
        clear_container(self.folders_box)
        for path in self._sources:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            label = Gtk.Label(label=path, xalign=0.0)
            label.set_line_wrap(True)
            row.pack_start(label, True, True, 0)
            remove = Gtk.Button(label=tr("bk.remove_folder"))
            remove.get_style_context().add_class("mintsec-ghost-btn")
            remove.set_sensitive(len(self._sources) > 1)
            set_accessible(remove, f"{tr('bk.remove_folder')}: {path}", tr("bk.remove_folder_desc"))
            remove.connect(
                "clicked",
                lambda _b, gone=path: self._on_change(include_paths=[p for p in self._sources if p != gone]),
            )
            row.pack_start(remove, False, False, 0)
            self.folders_box.pack_start(row, False, False, 0)
        self.folders_box.show_all()

    def add_folder(self, path: str) -> None:
        # Uma pasta que já está dentro de outra escolhida seria redundante
        if not any(Path(path).is_relative_to(known) for known in self._sources):
            kept = [known for known in self._sources if not Path(known).is_relative_to(path)]
            self._on_change(include_paths=[*kept, path])

    def _on_add_folder(self, *_args: object) -> None:
        path = choose_folder(self.get_toplevel(), tr("bk.add_folder"))
        if path:
            self.add_folder(path)


def choose_folder(parent: Gtk.Window, title: str) -> str | None:
    chooser = Gtk.FileChooserDialog(title=title, transient_for=parent, action=Gtk.FileChooserAction.SELECT_FOLDER)
    chooser.add_buttons(
        tr("common.cancel"), Gtk.ResponseType.CANCEL, tr("common.select"), Gtk.ResponseType.OK
    )
    path = chooser.get_filename() if chooser.run() == Gtk.ResponseType.OK else None
    chooser.destroy()
    return path
