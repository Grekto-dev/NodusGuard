"""Página Recuperação em Flat Design: Meus arquivos, Sistema (Timeshift) e USB de resgate."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

from mintsec.formatting import format_error_message  # noqa: E402
from mintsec.restic_repo import BackupError, WrongPassword  # noqa: E402
from mintsec_ui.a11y import relate_label, set_accessible  # noqa: E402
from mintsec_ui.actions import run_ui_task  # noqa: E402
from mintsec_ui.dialogs.backup_copies import (  # noqa: E402
    BackupCopiesDialog,
    ask_backup_password,
    explain_backup_error,
)
from mintsec_ui.dialogs.confirm import ask_action_confirmation  # noqa: E402
from mintsec_ui.i18n import format_ui_bytes, format_ui_datetime, localize_text, tr  # noqa: E402
from mintsec_ui.pages.backup_options import BackupOptions, choose_folder  # noqa: E402
from mintsec_ui.widgets import (  # noqa: E402
    clear_container,
    make_empty_state,
    make_icon_chip,
    make_illustration,
    make_pill,
)


def populate_incident_cards(
    container: Gtk.Box,
    parent_window: Any,
    controller: Any,
    on_cleaned: Any = None,
) -> None:
    """Popula a seção de Pasta do Incidente em Recuperação e em Atividade."""
    clear_container(container)
    inc_title = Gtk.Label(label=tr("rec.inc_title"), xalign=0.0)
    inc_title.get_style_context().add_class("mintsec-section-title")
    container.pack_start(inc_title, False, False, 0)
    reports = controller.incident_manager.list_incidents()
    if not reports:
        container.pack_start(
            make_empty_state(
                "folder-symbolic",
                tr("rec.inc_empty_title"),
                tr("rec.inc_empty_sub"),
            ),
            False,
            False,
            0,
        )
    else:
        for rep in reports:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.set_margin_top(4)
            info = Gtk.Label(
                label=tr(
                    "rec.inc_row",
                    iid=rep.incident_id,
                    count=len(rep.items),
                    size=format_ui_bytes(rep.total_bytes),
                    path=rep.incident_dir,
                ),
                xalign=0.0,
            )
            info.set_line_wrap(True)
            clean_btn = Gtk.Button(label=tr("rec.inc_clean_btn"))
            clean_btn.get_style_context().add_class("destructive-action")
            set_accessible(
                clean_btn,
                tr("rec.inc_clean_a11y", iid=rep.incident_id),
                tr("rec.inc_clean_desc"),
            )

            def _cleanup(_b: Gtk.Button, iid: str = rep.incident_id) -> None:
                ok = ask_action_confirmation(
                    parent_window,
                    title=tr("rec.inc_confirm_title"),
                    summary=tr("rec.inc_confirm_summary", iid=iid),
                    actor=tr("rec.inc_confirm_actor"),
                    evidence=tr("rec.inc_confirm_evidence"),
                    confirm_label=tr("rec.inc_confirm_label"),
                    confirm_effect=tr("rec.inc_confirm_effect"),
                    destructive=True,
                )
                if ok:
                    freed = controller.incident_manager.cleanup_incident(iid, confirmed=True)
                    if on_cleaned is not None:
                        on_cleaned(freed)
                    parent_window.refresh_all(force=False)

            clean_btn.connect("clicked", _cleanup)
            row.pack_start(info, True, True, 0)
            row.pack_start(clean_btn, False, False, 0)
            container.pack_start(row, False, False, 0)
    container.show_all()


class RecoveryPage(Gtk.Box):
    """Gerencia cópias pessoais, pontos do sistema, pasta do incidente e USB de resgate."""

    def __init__(self, app_window: Any) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.app_window = app_window
        self._preselected_path: str | None = None
        self._last_inc_sig: Any = None
        self._last_ts_sig: Any = None
        self._last_usb_sig: Any = None
        self._last_options_sig: Any = None
        self._saved_destination: tuple[str, str] | None = None
        self._cancel_event: threading.Event | None = None  # existe só durante uma operação

        self.notebook = Gtk.Notebook()
        self.notebook.get_style_context().add_class("mintsec-tabs")
        self.pack_start(self.notebook, True, True, 0)

        self.files_tab = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.files_tab.set_margin_top(6)
        self.files_tab.set_margin_bottom(12)
        self._build_files_tab()
        self._tab_files_lbl = Gtk.Label(label="")
        self.notebook.append_page(self.files_tab, self._tab_files_lbl)

        self.system_tab = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.system_tab.set_margin_top(6)
        self.system_tab.set_margin_bottom(12)
        self._build_system_tab()
        self._tab_system_lbl = Gtk.Label(label="")
        self.notebook.append_page(self.system_tab, self._tab_system_lbl)

        self.rescue_tab = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.rescue_tab.set_margin_top(6)
        self.rescue_tab.set_margin_bottom(12)
        self._build_rescue_tab()
        self._tab_rescue_lbl = Gtk.Label(label="")
        self.notebook.append_page(self.rescue_tab, self._tab_rescue_lbl)

        self.apply_language()

    def select_tab(self, tab_name: str, path: str | None = None) -> None:
        mapping = {"files": 0, "system": 1, "rescue": 2}
        if tab_name in mapping:
            self.notebook.set_current_page(mapping[tab_name])
        if path:
            self._preselected_path = path
            self.restore_filter_entry.set_text(path)
            self.setup_expander.set_expanded(True)

    def _build_files_tab(self) -> None:
        hero_card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=18)
        hero_card.get_style_context().add_class("mintsec-card")
        hero_card.get_style_context().add_class("mintsec-hero-card")

        self._art = make_illustration(
            "spot_recovery.png",
            108,
            fallback_icon="folder-saved-search-symbolic",
            a11y_name=tr("rec.art_a11y"),
        )
        self._art.set_valign(Gtk.Align.CENTER)
        hero_card.pack_start(self._art, False, False, 0)

        hero_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self._files_hdr = Gtk.Label(label="", xalign=0.0)
        self._files_hdr.get_style_context().add_class("mintsec-hero-title")
        hero_body.pack_start(self._files_hdr, False, False, 0)

        self._files_sub = Gtk.Label(label="", xalign=0.0)
        self._files_sub.set_line_wrap(True)
        self._files_sub.get_style_context().add_class("mintsec-muted")
        hero_body.pack_start(self._files_sub, False, False, 0)

        metrics_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        metrics_row.set_homogeneous(True)

        chip_bk = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        chip_bk.get_style_context().add_class("mintsec-metric-chip")
        self._bk_cap = Gtk.Label(label="", xalign=0.0)
        self._bk_cap.get_style_context().add_class("mintsec-caption")
        self.last_bk_lbl = Gtk.Label(label="", xalign=0.0)
        self.last_bk_lbl.get_style_context().add_class("mintsec-metric-value")
        chip_bk.pack_start(self._bk_cap, False, False, 0)
        chip_bk.pack_start(self.last_bk_lbl, False, False, 0)

        chip_tst = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        chip_tst.get_style_context().add_class("mintsec-metric-chip")
        self._tst_cap = Gtk.Label(label="", xalign=0.0)
        self._tst_cap.get_style_context().add_class("mintsec-caption")
        self.last_tst_lbl = Gtk.Label(label="", xalign=0.0)
        self.last_tst_lbl.get_style_context().add_class("mintsec-metric-value")
        chip_tst.pack_start(self._tst_cap, False, False, 0)
        chip_tst.pack_start(self.last_tst_lbl, False, False, 0)

        metrics_row.pack_start(chip_bk, True, True, 0)
        metrics_row.pack_start(chip_tst, True, True, 0)
        chip_space = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        chip_space.get_style_context().add_class("mintsec-metric-chip")
        self._space_cap = Gtk.Label(label="", xalign=0.0)
        self._space_cap.get_style_context().add_class("mintsec-caption")
        self.space_lbl = Gtk.Label(label="", xalign=0.0)
        self.space_lbl.get_style_context().add_class("mintsec-metric-value")
        chip_space.pack_start(self._space_cap, False, False, 0)
        chip_space.pack_start(self.space_lbl, False, False, 0)
        metrics_row.pack_start(chip_space, True, True, 0)
        hero_body.pack_start(metrics_row, False, False, 0)

        action_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_backup_now = Gtk.Button(label="")
        self.btn_backup_now.get_style_context().add_class("mintsec-primary-cta")
        self.btn_backup_now.connect("clicked", self._on_backup_now)

        self.btn_restore_other = Gtk.Button(label="")
        self.btn_restore_other.get_style_context().add_class("mintsec-ghost-btn")
        self.btn_restore_other.connect("clicked", self._on_restore_other_folder)

        action_row.pack_start(self.btn_backup_now, False, False, 0)
        action_row.pack_start(self.btn_restore_other, False, False, 0)

        self.btn_estimate = Gtk.Button(label="")
        self.btn_estimate.connect("clicked", self._on_estimate)
        self.btn_copies = Gtk.Button(label="")
        self.btn_copies.connect("clicked", self._on_manage_copies)
        self.btn_cancel = Gtk.Button(label="")
        self.btn_cancel.connect("clicked", self._on_cancel)
        self.btn_cancel.set_no_show_all(True)
        for button in (self.btn_estimate, self.btn_copies, self.btn_cancel):
            button.get_style_context().add_class("mintsec-ghost-btn")
            action_row.pack_start(button, False, False, 0)
        hero_body.pack_start(action_row, False, False, 0)

        self.files_feedback = Gtk.Label(label="", xalign=0.0)
        self.files_feedback.set_line_wrap(True)
        self.files_feedback.get_style_context().add_class("mintsec-muted")
        hero_body.pack_start(self.files_feedback, False, False, 0)

        hero_card.pack_start(hero_body, True, True, 0)
        self.files_tab.pack_start(hero_card, False, False, 0)

        # Opções de destino e manutenção recolhíveis para manter a tela leve
        cfg_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        cfg_card.get_style_context().add_class("mintsec-card")

        self.setup_expander = Gtk.Expander(label="")
        self.setup_expander.get_style_context().add_class("mintsec-expander")

        exp_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        exp_box.set_margin_top(10)

        self._guidance_lbl = Gtk.Label(label="", xalign=0.0)
        self._guidance_lbl.set_line_wrap(True)
        self._guidance_lbl.get_style_context().add_class("mintsec-muted")
        exp_box.pack_start(self._guidance_lbl, False, False, 0)

        repo_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._repo_lbl = Gtk.Label(label="", xalign=0.0)
        self.repo_entry = Gtk.Entry()
        relate_label(self._repo_lbl, self.repo_entry)

        self.repo_type_combo = Gtk.ComboBoxText()

        self._save_repo_btn = Gtk.Button(label="")
        self._save_repo_btn.connect("clicked", self._on_save_repo)

        self._choose_repo_btn = Gtk.Button(label="")
        self._choose_repo_btn.connect("clicked", self._on_choose_repo)

        repo_row.pack_start(self._repo_lbl, False, False, 0)
        repo_row.pack_start(self.repo_entry, True, True, 0)
        repo_row.pack_start(self._choose_repo_btn, False, False, 0)
        repo_row.pack_start(self.repo_type_combo, False, False, 0)
        repo_row.pack_start(self._save_repo_btn, False, False, 0)
        exp_box.pack_start(repo_row, False, False, 0)

        self.options = BackupOptions(self._on_option_changed, self._on_auto_toggled)
        exp_box.pack_start(self.options, False, False, 0)

        filter_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._filter_lbl = Gtk.Label(label="", xalign=0.0)
        self.restore_filter_entry = Gtk.Entry()
        relate_label(self._filter_lbl, self.restore_filter_entry)
        filter_row.pack_start(self._filter_lbl, False, False, 0)
        filter_row.pack_start(self.restore_filter_entry, True, True, 0)
        exp_box.pack_start(filter_row, False, False, 0)

        extra_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_test_restore = Gtk.Button(label="")
        self.btn_test_restore.get_style_context().add_class("mintsec-ghost-btn")
        self.btn_test_restore.connect("clicked", self._on_test_restore)
        extra_row.pack_start(self.btn_test_restore, False, False, 0)
        exp_box.pack_start(extra_row, False, False, 0)

        self.setup_expander.add(exp_box)
        cfg_card.pack_start(self.setup_expander, False, False, 0)
        self.files_tab.pack_start(cfg_card, False, False, 0)

        # Seção da pasta do incidente
        self.incident_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.incident_card.get_style_context().add_class("mintsec-card")
        self.files_tab.pack_start(self.incident_card, False, False, 0)

    def _build_system_tab(self) -> None:
        self.timeshift_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.system_tab.pack_start(self.timeshift_box, False, False, 0)

    def _build_rescue_tab(self) -> None:
        callout = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        callout.get_style_context().add_class("mintsec-callout")
        callout.pack_start(make_icon_chip("drive-removable-media-symbolic", pixel_size=16, tone="warn"), False, False, 0)
        self._rescue_callout_lbl = Gtk.Label(label="", xalign=0.0)
        self._rescue_callout_lbl.set_line_wrap(True)
        self._rescue_callout_lbl.get_style_context().add_class("mintsec-muted")
        callout.pack_start(self._rescue_callout_lbl, True, True, 0)
        self.rescue_tab.pack_start(callout, False, False, 0)

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        card.get_style_context().add_class("mintsec-card")
        self._usb_list_title = Gtk.Label(label="", xalign=0.0)
        self._usb_list_title.get_style_context().add_class("mintsec-section-title")
        card.pack_start(self._usb_list_title, False, False, 0)

        self.usb_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.pack_start(self.usb_list_box, False, False, 0)
        self.rescue_tab.pack_start(card, False, False, 0)

    def apply_language(self) -> None:
        self._tab_files_lbl.set_text(tr("rec.tab_files"))
        self._tab_system_lbl.set_text(tr("rec.tab_system"))
        self._tab_rescue_lbl.set_text(tr("rec.tab_rescue"))

        set_accessible(self._art, tr("rec.art_a11y"), tr("rec.art_a11y"))
        self._files_hdr.set_text(tr("rec.files_title"))
        self._files_sub.set_text(tr("rec.files_sub"))
        self._bk_cap.set_text(tr("rec.last_backup_cap"))
        self._tst_cap.set_text(tr("rec.last_test_cap"))

        bk_lbl = tr("rec.btn_backup_now")
        self.btn_backup_now.set_label(bk_lbl)
        set_accessible(self.btn_backup_now, bk_lbl, tr("rec.btn_backup_desc"))

        self.btn_restore_other.set_label(tr("rec.btn_restore_other"))
        set_accessible(self.btn_restore_other, tr("rec.btn_restore_other_a11y"), tr("rec.btn_restore_other_desc"))

        self.setup_expander.set_label(tr("rec.setup_expander"))
        set_accessible(self.setup_expander, tr("rec.setup_expander"), tr("rec.setup_expander_desc"))
        self._guidance_lbl.set_text(tr("rec.guidance"))

        self._repo_lbl.set_text(tr("rec.repo_label"))
        self.repo_entry.set_placeholder_text(tr("rec.repo_placeholder"))
        set_accessible(self.repo_entry, tr("rec.repo_a11y"), tr("rec.repo_desc"))

        active_repo_type = self.repo_type_combo.get_active_id() or "removable_offline"
        self.repo_type_combo.remove_all()
        self.repo_type_combo.append("removable_offline", tr("rec.type_removable"))
        self.repo_type_combo.append("append_only_remote", tr("rec.type_remote"))
        self.repo_type_combo.append("local", tr("rec.type_local"))
        self.repo_type_combo.set_active_id(active_repo_type)
        set_accessible(self.repo_type_combo, tr("rec.type_a11y"), tr("rec.type_desc"))

        self._save_repo_btn.set_label(tr("common.save"))
        set_accessible(self._save_repo_btn, tr("rec.save_repo_a11y"), tr("rec.save_repo_desc"))

        self._choose_repo_btn.set_label(tr("bk.choose_destination"))
        set_accessible(self._choose_repo_btn, tr("bk.choose_destination"), tr("rec.repo_desc"))
        self._space_cap.set_text(tr("bk.space_cap"))
        for button, key in (
            (self.btn_estimate, "bk.estimate"),
            (self.btn_copies, "bk.manage"),
            (self.btn_cancel, "bk.cancel"),
        ):
            button.set_label(tr(key))
            set_accessible(button, tr(key), tr(f"{key}_desc"))
        self.options.apply_language()

        self._filter_lbl.set_text(tr("rec.filter_label"))
        self.restore_filter_entry.set_placeholder_text(tr("rec.filter_placeholder"))
        set_accessible(self.restore_filter_entry, tr("rec.filter_a11y"), tr("rec.filter_desc"))

        tst_lbl = tr("rec.test_restore_btn")
        self.btn_test_restore.set_label(tst_lbl)
        set_accessible(self.btn_test_restore, tst_lbl, tr("rec.test_restore_desc"))

        self._rescue_callout_lbl.set_text(tr("rec.rescue_callout"))
        self._usb_list_title.set_text(tr("rec.usb_list_title"))

        self._last_inc_sig = None
        self._last_ts_sig = None
        self._last_usb_sig = None

    def refresh(self, statuses: dict[str, Any] | None = None) -> None:
        controller = self.app_window.controller
        lang = controller.config_store.load().language
        if statuses is not None and "recovery" in statuses and "rescue" in statuses:
            st = statuses["recovery"]
            rescue_st = statuses["rescue"]
        elif controller.is_live_host_runner:
            cached = controller.get_cached_statuses()
            if cached is not None and "recovery" in cached and "rescue" in cached:
                st = cached["recovery"]
                rescue_st = cached["rescue"]
            else:
                st = None
                rescue_st = None
        else:
            st = controller.recovery.query_status()
            rescue_st = controller.rescue.query_status()

        if st is not None:
            # Lida agora: o estado em cache pode ser anterior à mudança que o usuário acabou de fazer
            restic_cfg = controller.recovery.current_config()
            repo_val = (restic_cfg.get("repo_path") or "").strip()
            destination = (repo_val, restic_cfg.get("repo_type", "removable_offline"))
            if destination != self._saved_destination:
                # Só depois de salvar: atualizar a tela não pode apagar o que está sendo digitado
                self._saved_destination = destination
                self.repo_entry.set_text(repo_val)
                self.repo_type_combo.set_active_id(destination[1])
                if not repo_val:
                    self.setup_expander.set_expanded(True)
            self._refresh_options(restic_cfg)
            self._show_space(restic_cfg)

            last_bk = (
                format_ui_datetime(restic_cfg.get("last_backup_at"))
                if restic_cfg.get("last_backup_at")
                else tr("rec.last_backup_never")
            )
            last_tst = format_ui_datetime(restic_cfg.get("last_restore_test_at"))
            tst_res = localize_text(restic_cfg.get("last_restore_test_result")) or tr("rec.last_test_never")
            self.last_bk_lbl.set_text(last_bk)
            self.last_tst_lbl.set_text(f"{last_tst} · {tst_res}" if restic_cfg.get("last_restore_test_at") else tst_res)
            self._refresh_timeshift(st.details.get("timeshift", {}), lang)
        else:
            self.last_bk_lbl.set_text(tr("common.checking"))
            self.last_tst_lbl.set_text(tr("common.checking"))

        reports = controller.incident_manager.list_incidents()
        inc_sig = (lang, tuple((r.incident_id, r.total_bytes, len(r.items)) for r in reports))
        if inc_sig != self._last_inc_sig:
            self._last_inc_sig = inc_sig
            populate_incident_cards(
                self.incident_card,
                self.app_window,
                controller,
                on_cleaned=lambda freed: self.files_feedback.set_text(
                    tr("rec.inc_cleaned_msg", size=format_ui_bytes(freed))
                ),
            )

        if rescue_st is not None:
            self._refresh_usb_list(rescue_st, lang)

    def _refresh_timeshift(self, ts: dict[str, Any], lang: str = "en") -> None:
        sig = (
            lang,
            ts.get("installed"),
            ts.get("version"),
            ts.get("mode"),
            tuple((s.get("name"), s.get("mode"), s.get("comments")) for s in ts.get("snapshots", [])),
        )
        if sig == self._last_ts_sig:
            return
        self._last_ts_sig = sig

        clear_container(self.timeshift_box)
        ts_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        ts_card.get_style_context().add_class("mintsec-card")

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        hdr.pack_start(make_icon_chip("document-revert-symbolic", pixel_size=18, tone="accent"), False, False, 0)
        ts_title = Gtk.Label(label=tr("rec.ts_title"), xalign=0.0)
        ts_title.get_style_context().add_class("mintsec-section-title")
        hdr.pack_start(ts_title, True, True, 0)
        if ts.get("installed"):
            hdr.pack_start(
                make_pill(tr("rec.ts_mode", mode=ts.get("mode", "local")), tone="neutral"),
                False,
                False,
                0,
            )
        ts_card.pack_start(hdr, False, False, 0)

        if not ts.get("installed"):
            ts_card.pack_start(
                make_empty_state(
                    "document-revert-symbolic",
                    tr("rec.ts_missing_title"),
                    tr("rec.ts_missing_sub"),
                ),
                False,
                False,
                0,
            )
        else:
            meta = Gtk.Label(
                label=tr("rec.ts_meta", version=ts.get("version"), origin=ts.get("origin")),
                xalign=0.0,
            )
            meta.get_style_context().add_class("mintsec-muted")
            ts_card.pack_start(meta, False, False, 0)
            snaps = ts.get("snapshots", [])
            if not snaps:
                ts_card.pack_start(
                    make_empty_state(
                        "document-revert-symbolic",
                        tr("rec.ts_empty_title"),
                        tr("rec.ts_empty_sub"),
                    ),
                    False,
                    False,
                    0,
                )
            else:
                for snap in snaps:
                    s_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                    s_row.pack_start(Gtk.Label(label=snap["name"], xalign=0.0), False, False, 0)
                    s_row.pack_start(make_pill(snap["mode"], tone="neutral"), False, False, 0)
                    c_lbl = Gtk.Label(label=snap.get("comments") or tr("rec.ts_comment_fallback"), xalign=0.0)
                    c_lbl.get_style_context().add_class("mintsec-muted")
                    s_row.pack_start(c_lbl, True, True, 0)
                    ts_card.pack_start(s_row, False, False, 0)
        self.timeshift_box.pack_start(ts_card, False, False, 0)
        self.timeshift_box.show_all()

    def _refresh_usb_list(self, rescue_st: Any, lang: str = "en") -> None:
        candidates = rescue_st.details.get("candidates", [])
        safe = [c for c in candidates if c.get("safe_for_rescue_write")]
        sig = (
            lang,
            rescue_st.details.get("protected_count", 0),
            bool(rescue_st.details.get("h7_approved")),
            tuple((c.get("path"), c.get("size_bytes"), c.get("model")) for c in safe),
        )
        if sig == self._last_usb_sig:
            return
        self._last_usb_sig = sig

        clear_container(self.usb_list_box)
        if not safe:
            self.usb_list_box.pack_start(
                make_empty_state(
                    "drive-removable-media-symbolic",
                    tr("rec.usb_empty_title"),
                    tr("rec.usb_empty_sub", count=rescue_st.details.get("protected_count", 0)),
                ),
                False,
                False,
                0,
            )
        else:
            for c in safe:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                lbl = Gtk.Label(
                    label=f"{c['model']} ({format_ui_bytes(c['size_bytes'])}) — {c['path']} [{c.get('serial') or c.get('wwn')}]",
                    xalign=0.0,
                )
                lbl.set_line_wrap(True)
                row.pack_start(lbl, True, True, 0)
                self.usb_list_box.pack_start(row, False, False, 0)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        write_lbl = tr("rec.usb_write_btn")
        write_btn = Gtk.Button(label=write_lbl)
        can_write = bool(safe) and bool(rescue_st.details.get("h7_approved"))
        write_btn.set_sensitive(can_write)
        if can_write:
            write_btn.get_style_context().add_class("destructive-action")
        set_accessible(write_btn, write_lbl, tr("rec.usb_write_desc"))
        if safe:
            write_btn.connect("clicked", lambda b, cand=safe[0]: self._on_write_rescue_usb(cand, busy_widget=b))
        btn_row.pack_start(write_btn, False, False, 0)
        self.usb_list_box.pack_start(btn_row, False, False, 0)
        self.usb_list_box.show_all()

    def _on_write_rescue_usb(self, cand_dict: dict[str, Any], busy_widget: Any = None) -> None:
        from mintsec.services.rescue import BlockDeviceCandidate

        chooser = Gtk.FileChooserDialog(
            title=tr("rec.usb_choose_iso"),
            transient_for=self.app_window,
            action=Gtk.FileChooserAction.OPEN,
        )
        chooser.add_buttons(
            tr("common.cancel"),
            Gtk.ResponseType.CANCEL,
            tr("common.select"),
            Gtk.ResponseType.OK,
        )
        iso_path = chooser.get_filename() if chooser.run() == Gtk.ResponseType.OK else None
        chooser.destroy()
        if not iso_path:
            return

        ok = ask_action_confirmation(
            self.app_window,
            title=tr("rec.usb_confirm_title"),
            summary=tr(
                "rec.usb_confirm_summary",
                model=cand_dict["model"],
                size=format_ui_bytes(cand_dict["size_bytes"]),
                path=cand_dict["path"],
            ),
            actor=tr("rec.usb_confirm_actor"),
            evidence=tr(
                "rec.usb_confirm_evidence",
                serial=cand_dict.get("serial") or cand_dict.get("wwn"),
                iso=iso_path,
            ),
            confirm_label=tr("rec.usb_write_btn"),
            confirm_effect=tr("rec.usb_confirm_effect"),
            destructive=True,
        )
        if not ok:
            return

        cand = BlockDeviceCandidate(**cand_dict)
        op_label = tr("win.activity_usb_write")

        def _done(res: dict[str, Any]) -> None:
            self.files_feedback.set_text(
                tr("rec.usb_done_msg", size=format_ui_bytes(res["bytes_written"]), sha=res["sha256"][:12])
            )

        def _err(exc: Exception) -> None:
            self.files_feedback.set_text(tr("rec.usb_fail_msg", err=format_error_message(exc)))
            if hasattr(self.app_window, "show_error"):
                self.app_window.show_error(exc, operation=op_label)

        run_ui_task(
            self.app_window,
            lambda: self.app_window.controller.rescue.validate_and_write_image(
                image_path=Path(iso_path),
                target_path=Path(cand.path),
                expected_identity=cand,
                reopened_identity=cand,
                confirmed=True,
                use_udisks2=True,
            ),
            on_success=_done,
            on_error=_err,
            busy_widget=busy_widget if isinstance(busy_widget, Gtk.Widget) else None,
            activity_label=op_label,
            category="rescue",
        )

    # --- Cópias pessoais ---

    @property
    def busy(self) -> bool:
        """Há uma operação de cópia em andamento."""
        return self._cancel_event is not None

    def _refresh_options(self, config: dict[str, Any]) -> None:
        sources = self.app_window.controller.recovery.source_paths()
        signature = (repr(sorted(config.items(), key=lambda item: item[0])), tuple(sources))
        if signature != self._last_options_sig:
            self._last_options_sig = signature
            self.options.load(config, config.get("include_paths") or sources)

    def _show_space(self, config: dict[str, Any]) -> None:
        stats = config.get("last_backup_stats") or {}
        if not stats:
            self.space_lbl.set_text("—")
            return
        used = format_ui_bytes(int(stats.get("used_bytes") or 0))
        limit = int(config.get("limit_gb") or 0)
        space = tr("bk.space_of", used=used, limit=limit) if limit else used
        self.space_lbl.set_text(f"{space} · {tr('bk.copies_count', count=stats.get('snapshots', 0))}")

    def _apply(self, change: Callable[[], Any]) -> bool:
        try:
            change()
        except (ValueError, RuntimeError, OSError) as exc:
            self.files_feedback.set_text(explain_backup_error(exc))
            return False
        finally:
            self._last_options_sig = None
            self.app_window.controller.invalidate_cache("recovery")
            self.app_window.refresh_all(force=True)
        return True

    def _on_option_changed(self, **option: Any) -> None:
        self._apply(lambda: self.app_window.controller.recovery.configure(**option))

    def _on_choose_repo(self, *_args: object) -> None:
        folder = choose_folder(self.app_window, tr("bk.choose_destination"))
        if folder:
            # Uma pasta própria evita misturar as cópias com arquivos que já estejam lá
            ready = (Path(folder) / "config").is_file() and (Path(folder) / "snapshots").is_dir()
            self.repo_entry.set_text(folder if ready else str(Path(folder) / "NodusGuard-copias"))

    def _on_save_repo(self, *_args: object) -> None:
        repo_path = self.repo_entry.get_text().strip()
        repo_type = self.repo_type_combo.get_active_id() or "removable_offline"
        recovery = self.app_window.controller.recovery
        if self._apply(lambda: recovery.configure(repo_path=repo_path, repo_type=repo_type)):
            self.files_feedback.set_text(tr("rec.repo_saved_msg"))

    def _ask_password(self, title: str, *, creating: bool = False) -> str | None:
        return ask_backup_password(self.app_window, title=title, creating=creating)

    def _password_for(self, title: str, *, may_create: bool) -> str | None:
        """Senha guardada ou digitada; None se faltar destino ou o usuário desistir."""
        recovery = self.app_window.controller.recovery
        if not recovery.has_destination():
            self.setup_expander.set_expanded(True)
            self.files_feedback.set_text(tr("bk.need_destination"))
            return None
        creating = recovery.needs_new_repository()
        if creating and not may_create:
            self.files_feedback.set_text(tr("rec.restore_empty_msg"))
            return None
        return recovery.saved_password() or self._ask_password(title, creating=creating)

    def _set_busy(self, cancel_event: threading.Event | None) -> None:
        self._cancel_event = cancel_event
        for button in (self.btn_backup_now, self.btn_restore_other, self.btn_estimate, self.btn_copies):
            button.set_sensitive(cancel_event is None)
        self.btn_test_restore.set_sensitive(cancel_event is None)
        self.btn_cancel.set_visible(cancel_event is not None)
        self.btn_cancel.set_sensitive(True)

    def _on_cancel(self, *_args: object) -> None:
        if self._cancel_event is not None:
            self._cancel_event.set()
            self.btn_cancel.set_sensitive(False)
            self.files_feedback.set_text(tr("bk.cancelling"))

    def _run(
        self,
        work: Callable[[threading.Event, Callable[[int, int, str], None] | None], Any],
        *,
        label: str,
        on_success: Callable[[Any], None],
        failure_key: str,
        on_failure: Callable[[Exception], None] | None = None,
    ) -> None:
        """Executa uma operação de cópia por vez, fora da interface."""
        if self.busy:
            return
        cancel_event = threading.Event()
        self._set_busy(cancel_event)

        def _done(result: Any) -> None:
            self._set_busy(None)
            self.app_window.controller.invalidate_cache("recovery")
            on_success(result)
            self.app_window.refresh_all(force=True)

        def _failed(exc: Exception) -> None:
            self._set_busy(None)
            recovery = self.app_window.controller.recovery
            if isinstance(exc, WrongPassword) and recovery.saved_password() is not None:
                recovery.remember_password(None)  # deixou de valer: pedir de novo na próxima
            self.app_window.controller.invalidate_cache("recovery")
            self.files_feedback.set_text(tr(failure_key, err=explain_backup_error(exc)))
            if on_failure is not None:
                on_failure(exc)
            elif not cancel_event.is_set() and not isinstance(exc, BackupError):
                self.app_window.show_error(exc, operation=label)
            self.app_window.refresh_all(force=True)

        run_ui_task(
            self.app_window,
            lambda on_progress: work(cancel_event, on_progress),
            on_success=_done,
            on_error=_failed,
            activity_label=label,
            category="recovery",
            pass_progress=True,
        )

    def _on_backup_now(self, *_args: object) -> None:
        password = self._password_for(tr("rec.pw_backup_title"), may_create=True)
        if password is not None:
            self.run_backup(password)

    def run_backup(self, password: str | None, *, on_automatic_end: Callable[[Exception | None], None] | None = None) -> None:
        """Faz uma cópia; ``on_automatic_end`` indica que ela foi iniciada pela agenda."""
        recovery = self.app_window.controller.recovery
        automatic = on_automatic_end is not None

        def _work(cancel_event: threading.Event, on_progress: Any) -> dict[str, Any]:
            # O chaveiro pode demorar a responder: consultado aqui, fora da interface
            secret = password or recovery.saved_password()
            if secret is None:
                raise BackupError("O chaveiro está bloqueado e a senha das cópias não pôde ser lida.")
            if not automatic:
                recovery.prepare_destination(password=secret)
            return recovery.backup_now(
                password=secret,
                cancel_event=cancel_event,
                on_progress=(lambda part: on_progress(int(part * 1000), 1000, "")) if on_progress else None,
                initiated_by="schedule" if automatic else "user",
            )

        def _done(result: dict[str, Any]) -> None:
            message = tr(
                "bk.done_partial" if result["partial"] and not result["missing"] else "bk.done",
                added=format_ui_bytes(result["added_bytes"]),
                used=format_ui_bytes(result["used_bytes"]),
            )
            if result["missing"]:
                message += " " + tr("bk.missing", folders=", ".join(result["missing"]))
            self.files_feedback.set_text(message)
            if on_automatic_end is not None:
                on_automatic_end(None)

        self._run(
            _work,
            label=tr("win.activity_backup"),
            on_success=_done,
            failure_key="rec.backup_fail_msg",
            on_failure=on_automatic_end,
        )

    def _on_estimate(self, *_args: object) -> None:
        password = self._password_for(tr("bk.estimate"), may_create=True)
        if password is None:
            return
        recovery = self.app_window.controller.recovery

        def _work(cancel_event: threading.Event, _on_progress: Any) -> dict[str, Any]:
            recovery.prepare_destination(password=password)
            return recovery.estimate_backup(password=password, cancel_event=cancel_event)

        self.files_feedback.set_text(tr("bk.estimating"))
        self._run(
            _work,
            label=tr("bk.estimating"),
            on_success=lambda estimate: self.files_feedback.set_text(self._describe_estimate(estimate)),
            failure_key="bk.estimate_failed",
        )

    @staticmethod
    def _describe_estimate(estimate: dict[str, Any]) -> str:
        parts = [
            tr(
                "bk.estimate_result",
                added=format_ui_bytes(estimate["added_bytes"]),
                files=estimate["files"],
                source=format_ui_bytes(estimate["source_bytes"]),
                used=format_ui_bytes(estimate["used_bytes"]),
            )
        ]
        if estimate["free_bytes"] is not None:
            parts.append(tr("bk.estimate_free", free=format_ui_bytes(estimate["free_bytes"])))
        if not estimate["fits"]:
            parts.append(tr("bk.estimate_too_big"))
        if estimate["same_disk"]:
            parts.append(tr("bk.same_disk"))
        return " ".join(parts)

    def _on_auto_toggled(self, active: bool) -> None:
        recovery = self.app_window.controller.recovery
        if not active:
            self._apply(lambda: (recovery.remember_password(None), recovery.disable()))
            return
        password = self._password_for(tr("bk.auto"), may_create=True)
        if password is None or self.busy:
            self._last_options_sig = None
            self.refresh()
            return

        def _work(_cancel_event: threading.Event, _on_progress: Any) -> None:
            # Confere a senha agora: descobrir o erro só na hora da cópia seria tarde
            recovery.prepare_destination(password=password)
            recovery.remember_password(password)
            recovery.enable()

        self._last_options_sig = None
        self._run(
            _work,
            label=tr("bk.auto"),
            on_success=lambda _result: self.files_feedback.set_text(tr("bk.auto_on")),
            failure_key="bk.auto_failed",
        )

    def _on_test_restore(self, *_args: object) -> None:
        password = self._password_for(tr("rec.pw_test_title"), may_create=False)
        if password is None:
            return
        self._run(
            lambda _cancel, _progress: self.app_window.controller.recovery.test_restore(password=password),
            label=tr("win.activity_test_restore"),
            on_success=lambda result: self.files_feedback.set_text(
                tr(
                    "rec.test_done_msg",
                    ts=format_ui_datetime(result.get("tested_at")),
                    res=localize_text(result.get("result")),
                )
            ),
            failure_key="rec.test_fail_msg",
        )

    def _on_manage_copies(self, *_args: object) -> None:
        password = self._password_for(tr("bk.manage"), may_create=False)
        if password is None:
            return
        self._run(
            lambda _cancel, _progress: self.app_window.controller.recovery.list_snapshots(password=password),
            label=tr("bk.listing"),
            on_success=lambda snapshots: self._show_copies(snapshots, password),
            failure_key="bk.list_failed",
        )

    def _show_copies(self, snapshots: list[Any], password: str) -> None:
        if not snapshots:
            self.files_feedback.set_text(tr("rec.restore_empty_msg"))
            return
        can_delete = self.repo_type_combo.get_active_id() != "append_only_remote"
        dialog = BackupCopiesDialog(self.app_window, snapshots, can_delete=can_delete)
        dialog.run()
        choice = dialog.choice
        dialog.destroy()
        if choice is None:
            return
        action, snapshot = choice
        if action == "restore":
            self._restore(password, snapshot)
        else:
            self._delete_copy(password, snapshot, last=snapshot.ours and sum(s.ours for s in snapshots) == 1)

    def _delete_copy(self, password: str, snapshot: Any, *, last: bool) -> None:
        when = format_ui_datetime(snapshot.created_at)
        confirmed = ask_action_confirmation(
            self.app_window,
            title=tr("bk.copy_delete"),
            summary=tr("bk.delete_last_summary" if last else "bk.delete_summary", ts=when),
            actor=tr("rec.files_title"),
            evidence=", ".join(snapshot.paths),
            confirm_label=tr("bk.copy_delete"),
            confirm_effect=tr("bk.delete_effect"),
            destructive=True,
        )
        if not confirmed:
            return
        self._run(
            lambda _cancel, _progress: self.app_window.controller.recovery.delete_snapshot(
                snapshot.snapshot_id, password=password
            ),
            label=tr("bk.deleting"),
            on_success=lambda freed: self.files_feedback.set_text(tr("bk.deleted", size=format_ui_bytes(freed))),
            failure_key="bk.delete_failed",
        )

    def _on_restore_other_folder(self, *_args: object) -> None:
        password = self._password_for(tr("rec.pw_restore_title"), may_create=False)
        if password is not None:
            self._restore(password, None)

    def _restore(self, password: str, snapshot: Any) -> None:
        """Recupera de uma cópia (a mais recente, se nenhuma for indicada) para outra pasta."""
        chosen = choose_folder(self.app_window, tr("rec.restore_choose_title"))
        if not chosen:
            return
        recovery = self.app_window.controller.recovery
        target_filter = self.restore_filter_entry.get_text().strip()

        def _work(_cancel_event: threading.Event, _on_progress: Any) -> None:
            source = snapshot or recovery.latest_snapshot(password=password)
            recovery.restore_files(
                snapshot_id=source.snapshot_id,
                paths=[target_filter] if target_filter else (source.paths or ["/"]),
                destination_dir=Path(chosen),
                password=password,
                overwrite_original=False,
            )

        self._run(
            _work,
            label=tr("bk.restoring"),
            on_success=lambda _result: self.files_feedback.set_text(tr("rec.restore_done_msg", path=chosen)),
            failure_key="rec.restore_fail_msg",
        )
