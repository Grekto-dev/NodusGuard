"""Menu das cópias pessoais: modo recomendado ou manual, o que copiar, espaço e agenda."""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable
from typing import Any, Protocol

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from mintsec.backup_plan import FILE_TYPES, KEEP_PERIODS, disk_choice, preset_paths  # noqa: E402
from mintsec.formatting import display_path  # noqa: E402
from mintsec_ui.a11y import relate_label, set_accessible  # noqa: E402
from mintsec_ui.dialogs.backup_choice import children_on_disk  # noqa: E402
from mintsec_ui.i18n import tr  # noqa: E402
from mintsec_ui.widgets import clear_container  # noqa: E402

SECTIONS = ("what", "space", "schedule", "copies", "destination")
_CHOICES: dict[str, tuple[str, ...]] = {
    "retention": ("minimal", "balanced", "long", "custom", "all"),
    "when_full": ("delete_oldest", "stop"),
    "compression": ("max", "auto", "off"),
}
_TYPING_DELAY_MS = 700


class OptionHandlers(Protocol):
    """O que o menu pede à página de recuperação."""

    def on_option_changed(self, **option: Any) -> bool: ...

    def on_mode_chosen(self, mode: str) -> None: ...

    def on_auto_toggled(self, active: bool) -> None: ...

    def on_pick_sources(self) -> None: ...

    def on_analyze(self) -> None: ...


class BackupOptions(Gtk.Box):
    """Cada mudança é aplicada na hora; mudar qualquer opção passa ao modo manual."""

    def __init__(self, handlers: OptionHandlers) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self._handlers = handlers
        self._config: dict[str, Any] = {}
        self._roots: list[str] = []
        self._choice = disk_choice([])
        self._preset_checks: dict[str, tuple[Gtk.CheckButton, list[str]]] = {}
        self._loading = False
        self._captions: list[tuple[str, Gtk.Label]] = []
        self._controls: list[tuple[str, Gtk.Widget]] = []
        self._typing: dict[str, tuple[int, Callable[[], Any]]] = {}
        self._units: dict[str, tuple[Gtk.Label, str, str]] = {}
        self.combos: dict[str, Gtk.ComboBoxText] = {}
        self.spins: dict[str, Gtk.SpinButton] = {}
        self.switches: dict[str, Gtk.Switch] = {}

        self._build_modes()
        self.stack = Gtk.Stack()
        self.stack.set_vhomogeneous(False)
        self.pages: dict[str, Gtk.Box] = {}
        for name in SECTIONS:
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            self.stack.add_titled(page, name, name)
            self.pages[name] = page
        self.switcher = Gtk.StackSwitcher()
        self.switcher.set_stack(self.stack)
        self.switcher.set_halign(Gtk.Align.START)
        self.switcher.get_style_context().add_class("mintsec-segmented")
        for button in self.switcher.get_children():
            button.get_style_context().add_class("mintsec-seg-btn")
        self.pack_start(self.switcher, False, False, 0)
        self.pack_start(self.stack, False, False, 0)
        self._build_what(self.pages["what"])
        self._build_space(self.pages["space"])
        self._build_schedule(self.pages["schedule"])
        self.apply_language()

    def show_section(self, name: str) -> None:
        self.stack.set_visible_child_name(name)

    def set_editable(self, editable: bool) -> None:
        for name in ("what", "space", "schedule"):
            self.pages[name].set_sensitive(editable)

    # --- Montagem ---

    def _build_modes(self) -> None:
        self.mode_buttons: dict[str, Gtk.RadioButton] = {}
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=24)
        box.set_homogeneous(True)
        group: Gtk.RadioButton | None = None
        for mode in ("recommended", "manual"):
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            button = Gtk.RadioButton.new_from_widget(group)
            group = group or button
            button.add(self._caption(f"bk.mode_{mode}", "mintsec-subtitle"))
            button.connect("toggled", self._on_mode_toggled, mode)
            column.pack_start(button, False, False, 0)
            column.pack_start(self._caption(f"bk.mode_{mode}_desc", "mintsec-muted"), False, False, 0)
            box.pack_start(column, True, True, 0)
            self.mode_buttons[mode] = button
            self._controls.append((f"bk.mode_{mode}", button))
        self.pack_start(box, False, False, 0)

    def _build_what(self, page: Gtk.Box) -> None:
        self.preset_title = self._caption("bk.presets", "mintsec-subtitle")
        self.preset_title.set_no_show_all(True)
        page.pack_start(self.preset_title, False, False, 0)
        self.preset_box = self._flow()
        page.pack_start(self.preset_box, False, False, 0)
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.pick_btn = self._button("bk.pick", self._handlers.on_pick_sources)
        self.analyze_btn = self._button("bk.usage", self._handlers.on_analyze)
        buttons.pack_start(self.pick_btn, False, False, 0)
        buttons.pack_start(self.analyze_btn, False, False, 0)
        page.pack_start(buttons, False, False, 4)
        page.pack_start(self._caption("bk.folders", "mintsec-subtitle"), False, False, 0)
        self.folders_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        page.pack_start(self.folders_box, False, False, 0)

        page.pack_start(self._caption("bk.types", "mintsec-subtitle"), False, False, 4)
        types = self._flow()
        self.type_checks: dict[str, Gtk.CheckButton] = {}
        for name, extensions in FILE_TYPES.items():
            check = Gtk.CheckButton(label="")
            check.set_tooltip_text(", ".join(f".{ext}" for ext in extensions))
            check.connect("toggled", self._on_type_toggled)
            types.add(check)
            self.type_checks[name] = check
        page.pack_start(types, False, False, 0)

        self.pattern_entry = Gtk.Entry()
        self.pattern_entry.connect("activate", self._on_add_pattern)
        control = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        control.pack_start(self.pattern_entry, True, True, 0)
        control.pack_start(self._button("bk.pattern_add", self._on_add_pattern), False, False, 0)
        self._add_row(page, "bk.patterns", control, self.pattern_entry)
        self.pattern_box = self._flow()
        self.pattern_box.set_halign(Gtk.Align.START)
        page.pack_start(self.pattern_box, False, False, 0)

        self._add_spin(page, "bk.max_file", "max_file_mb", 10_000_000, "bk.unit_mib", "bk.max_file_none", step=100)
        self._add_switch(page, "bk.skip", "skip_rebuildable")
        self._add_switch(page, "bk.skip_hidden", "skip_hidden")
        self._add_switch(page, "bk.cross", "cross_mounts")

    def _build_space(self, page: Gtk.Box) -> None:
        self._add_spin(page, "bk.limit", "limit_gb", 100_000, "bk.unit_gib", "bk.limit_none", step=5)
        self._add_spin(page, "bk.reserve", "reserve_gb", 100_000, "bk.unit_gib", "bk.reserve_auto", step=5)
        self._add_combo(page, "bk.when_full", "when_full")
        self._add_combo(page, "bk.retention", "retention")
        self.keep_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        self.keep_box.set_halign(Gtk.Align.END)
        self.keep_box.set_no_show_all(True)
        self.keep_spins: dict[str, Gtk.SpinButton] = {}
        for period in KEEP_PERIODS:
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            caption = self._caption(f"bk.keep_{period}", "mintsec-caption")
            spin = self._spin(999, 1, lambda: self._send_later("keep", self._read_keep))
            spin.set_width_chars(3)
            relate_label(caption, spin)
            column.pack_start(caption, False, False, 0)
            column.pack_start(spin, False, False, 0)
            column.show_all()
            self.keep_box.pack_start(column, False, False, 0)
            self.keep_spins[period] = spin
        page.pack_start(self.keep_box, False, False, 0)
        self._add_combo(page, "bk.compression", "compression")

    def _build_schedule(self, page: Gtk.Box) -> None:
        self.auto_switch = self._switch(self._handlers.on_auto_toggled)
        self._add_row(page, "bk.auto", self.auto_switch)
        self._add_spin(page, "bk.schedule", "schedule_days", 365, "bk.unit_days", "bk.unit_days", minimum=1)
        self._add_switch(page, "bk.battery", "skip_on_battery")

    def _caption(self, key: str, css: str) -> Gtk.Label:
        label = Gtk.Label(label="", xalign=0.0)
        label.set_line_wrap(True)
        label.get_style_context().add_class(css)
        self._captions.append((key, label))
        return label

    @staticmethod
    def _flow() -> Gtk.FlowBox:
        flow = Gtk.FlowBox()
        flow.set_selection_mode(Gtk.SelectionMode.NONE)
        flow.set_max_children_per_line(6)
        flow.set_column_spacing(12)
        return flow

    def _button(self, key: str, action: Callable[[], None]) -> Gtk.Button:
        button = Gtk.Button(label="")
        button.get_style_context().add_class("mintsec-ghost-btn")
        button.connect("clicked", lambda _b: action())
        self._controls.append((key, button))
        return button

    def _add_row(self, page: Gtk.Box, key: str, control: Gtk.Widget, target: Gtk.Widget | None = None) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        title = self._caption(key, "mintsec-subtitle")
        relate_label(title, target or control)
        text.pack_start(title, False, False, 0)
        text.pack_start(self._caption(f"{key}_desc", "mintsec-muted"), False, False, 0)
        control.set_valign(Gtk.Align.CENTER)
        row.pack_start(text, True, True, 0)
        row.pack_start(control, False, False, 0)
        page.pack_start(row, False, False, 2)
        self._controls.append((key, target or control))

    @staticmethod
    def _ignore_wheel(widget: Gtk.Widget, _event: Any) -> bool:
        # Rolar a página não pode trocar, sem querer, quantas cópias são mantidas
        widget.stop_emission_by_name("scroll-event")
        return False

    def _add_combo(self, page: Gtk.Box, key: str, option: str) -> None:
        combo = Gtk.ComboBoxText()

        def _changed(widget: Gtk.ComboBoxText) -> None:
            if not self._loading and widget.get_active_id() is not None:
                self._handlers.on_option_changed(**{option: widget.get_active_id()})

        combo.connect("changed", _changed)
        combo.connect("scroll-event", self._ignore_wheel)
        self._add_row(page, key, combo)
        self.combos[option] = combo

    def _spin(self, maximum: int, step: int, on_change: Callable[[], None], minimum: int = 0) -> Gtk.SpinButton:
        spin = Gtk.SpinButton.new_with_range(minimum, maximum, step)
        spin.set_numeric(True)
        spin.connect("value-changed", lambda _s: None if self._loading else on_change())
        spin.connect("scroll-event", self._ignore_wheel)
        return spin

    def _add_spin(
        self, page: Gtk.Box, key: str, option: str, maximum: int, unit: str, zero: str, *, step: int = 1, minimum: int = 0
    ) -> None:
        def _changed() -> None:
            self._show_unit(option)
            self._send_later(option, self.spins[option].get_value_as_int)

        spin = self._spin(maximum, step, _changed, minimum)
        label = Gtk.Label(label="", xalign=0.0)
        label.get_style_context().add_class("mintsec-muted")
        control = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        control.pack_start(spin, False, False, 0)
        control.pack_start(label, False, False, 0)
        self.spins[option] = spin
        self._units[option] = (label, unit, zero)
        self._add_row(page, key, control, spin)

    def _show_unit(self, option: str) -> None:
        label, unit, zero = self._units[option]
        label.set_text(tr(unit if self.spins[option].get_value_as_int() else zero))

    def _send_later(self, option: str, read: Callable[[], Any]) -> None:
        """Espera o usuário terminar de digitar ou de clicar nas setas."""

        def _send() -> bool:
            del self._typing[option]
            self._handlers.on_option_changed(**{option: read()})
            return False

        if option in self._typing:
            GLib.source_remove(self._typing[option][0])
        self._typing[option] = (GLib.timeout_add(_TYPING_DELAY_MS, _send), read)

    def flush(self) -> bool:
        """Aplica já o que acabou de ser digitado; falso se algum valor foi recusado."""
        waiting, self._typing = self._typing, {}
        values = {option: read() for option, (_source, read) in waiting.items()}  # aplicar uma recarrega a tela
        for source, _read in waiting.values():
            GLib.source_remove(source)
        refused = {k: v for k, v in values.items() if not self._handlers.on_option_changed(**{k: v})}
        if refused:  # de novo, para a explicação não ser coberta pelas mudanças aceitas
            self._handlers.on_option_changed(**refused)
        return not refused

    def _read_keep(self) -> dict[str, int]:
        return {period: spin.get_value_as_int() for period, spin in self.keep_spins.items()}

    def _switch(self, callback: Callable[[bool], None]) -> Gtk.Switch:
        switch = Gtk.Switch()
        switch.connect("notify::active", lambda s, _p: None if self._loading else callback(s.get_active()))
        return switch

    def _add_switch(self, page: Gtk.Box, key: str, option: str) -> None:
        switch = self._switch(lambda active: self._handlers.on_option_changed(**{option: active}))
        self._add_row(page, key, switch)
        self.switches[option] = switch

    def apply_language(self) -> None:
        for key, label in self._captions:
            label.set_text(tr(key))
        for name, page in self.pages.items():
            self.stack.child_set_property(page, "title", tr(f"bk.section_{name}"))
        for name, check in self.type_checks.items():
            check.set_label(tr(f"bk.type_{name}"))
            set_accessible(check, f"{tr('bk.types')} {tr(f'bk.type_{name}')}", check.get_tooltip_text())
        for period, spin in self.keep_spins.items():
            set_accessible(spin, f"{tr('bk.retention')}: {tr(f'bk.keep_{period}')}", tr("bk.retention_desc"))
        self.pattern_entry.set_placeholder_text(tr("bk.patterns_example"))
        for key, control in self._controls:
            if isinstance(control, Gtk.Button) and not isinstance(control, Gtk.ToggleButton):
                control.set_label(tr(key))
            set_accessible(control, tr(key), tr(f"{key}_desc"))
        self.load(self._config, self._roots)

    # --- Valores ---

    def load(self, config: dict[str, Any], roots: list[str]) -> None:
        """Mostra os valores salvos sem disparar gravações."""
        self._config, self._roots = dict(config), list(roots)
        if not config:
            return
        self._choice = disk_choice(roots, config["exclude_paths"])
        self._loading = True
        try:
            self.mode_buttons[config["mode"]].set_active(True)
            for option, combo in self.combos.items():
                combo.remove_all()
                for value in _CHOICES[option]:
                    combo.append(value, tr(f"bk.{option}_{value}"))
                combo.set_active_id(config[option])
            for option, spin in self.spins.items():
                being_typed = spin.is_focus() and spin.get_text() != str(spin.get_value_as_int())
                if option not in self._typing and not being_typed:
                    spin.set_value(int(config[option] or 0))
                self._show_unit(option)
            for option, switch in self.switches.items():
                switch.set_active(bool(config[option]))
            if "keep" not in self._typing:
                for period, spin in self.keep_spins.items():
                    spin.set_value(int(config["keep"].get(period, 0)))
            self.keep_box.set_visible(config["retention"] == "custom")
            self.auto_switch.set_active(bool(config["enabled"] and config["password_saved"]))
            for name, check in self.type_checks.items():
                check.set_active(name in config["exclude_types"])
            self._show_presets()
            self._show_folders()
            self._show_patterns()
        finally:
            self._loading = False

    def _on_mode_toggled(self, button: Gtk.RadioButton, mode: str) -> None:
        if button.get_active() and not self._loading:
            self._handlers.on_mode_chosen(mode)

    def _on_type_toggled(self, *_args: object) -> None:
        if not self._loading:
            chosen = [name for name, check in self.type_checks.items() if check.get_active()]
            self._handlers.on_option_changed(exclude_types=chosen)

    def _send_choice(self) -> None:
        if self._choice.roots:
            self._handlers.on_option_changed(
                include_paths=sorted(self._choice.roots), exclude_paths=sorted(self._choice.excluded)
            )
        else:  # a cópia precisa de pelo menos um item
            self.load(self._config, self._roots)

    def _show_presets(self) -> None:
        presets = preset_paths()
        self.preset_title.set_visible(bool(presets))
        if {name: paths for name, (_check, paths) in self._preset_checks.items()} != presets:
            clear_container(self.preset_box)
            self._preset_checks = {}
            for name, paths in presets.items():
                check = Gtk.CheckButton(label="")
                check.set_tooltip_text("\n".join(map(display_path, paths)))
                check.connect("toggled", self._on_preset_toggled, paths)
                self.preset_box.add(check)
                self._preset_checks[name] = (check, paths)
            self.preset_box.show_all()
        for name, (check, paths) in self._preset_checks.items():
            states = {self._choice.state(path) for path in paths}
            check.set_label(tr(f"bk.preset_{name}"))
            check.set_active(states == {"all"})
            check.set_inconsistent(states not in ({"all"}, {"none"}))
            set_accessible(check, tr(f"bk.preset_{name}"), check.get_tooltip_text())

    def _on_preset_toggled(self, _check: Gtk.CheckButton, paths: list[str]) -> None:
        if self._loading:
            return
        wanted = any(self._choice.state(path) != "all" for path in paths)
        for path in paths:
            (self._choice.include if wanted else self._choice.leave_out)(path, children_on_disk)
        self._send_choice()

    def _show_folders(self) -> None:
        clear_container(self.folders_box)
        excluded = Counter(self._choice.root_of(path) for path in self._choice.excluded)
        for path in sorted(self._choice.roots):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            text = display_path(path)
            details = [text]
            gone = excluded.get(path, 0)
            if gone:
                details.append(tr("bk.folder_except", count=gone))
            if not os.path.exists(path):
                details.append(tr("bk.folder_missing"))
            label = Gtk.Label(label="  ·  ".join(details), xalign=0.0)
            label.set_line_wrap(True)
            row.pack_start(label, True, True, 0)
            remove = Gtk.Button(label=tr("bk.remove_folder"))
            remove.get_style_context().add_class("mintsec-ghost-btn")
            remove.set_sensitive(len(self._choice.roots) > 1)
            set_accessible(remove, f"{tr('bk.remove_folder')}: {text}", tr("bk.remove_folder_desc"))
            remove.connect("clicked", self._on_remove_folder, path)
            row.pack_start(remove, False, False, 0)
            self.folders_box.pack_start(row, False, False, 0)
        self.folders_box.show_all()

    def _on_remove_folder(self, _button: Gtk.Button, path: str) -> None:
        self._choice.leave_out(path, children_on_disk)
        self._send_choice()
        self.pick_btn.grab_focus()  # o botão usado deixou de existir

    def _show_patterns(self) -> None:
        clear_container(self.pattern_box)
        for pattern in self._config["exclude_patterns"]:
            button = Gtk.Button(label=f"{pattern}  ✕")
            button.get_style_context().add_class("mintsec-ghost-btn")
            set_accessible(button, f"{tr('bk.remove_folder')}: {pattern}", tr("bk.patterns_desc"))
            button.connect("clicked", self._on_remove_pattern, pattern)
            self.pattern_box.add(button)
        self.pattern_box.show_all()

    def _on_remove_pattern(self, _button: Gtk.Button, pattern: str) -> None:
        self._handlers.on_option_changed(
            exclude_patterns=[p for p in self._config["exclude_patterns"] if p != pattern]
        )
        self.pattern_entry.grab_focus()

    def _on_add_pattern(self, *_args: object) -> None:
        pattern = self.pattern_entry.get_text().strip()
        if pattern and self._handlers.on_option_changed(
            exclude_patterns=[*self._config["exclude_patterns"], pattern]
        ):
            self.pattern_entry.set_text("")
