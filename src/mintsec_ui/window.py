"""Janela principal GTK 3 do NodusGuard em estilo minimalista Flat Design."""

from __future__ import annotations

import contextlib
import ctypes
import gc
import os
import time
from pathlib import Path
from typing import Any, Callable

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

from mintsec import APP_NAME  # noqa: E402
from mintsec.document_watch import DamageReport, DocumentWatcher  # noqa: E402
from mintsec.formatting import build_error_report, display_path, format_error_message  # noqa: E402
from mintsec.restic_repo import DestinationDamaged, SpaceLimitReached, SuspiciousChanges, is_remote  # noqa: E402
from mintsec.services.antimalware import ScanResult  # noqa: E402
from mintsec.services.catalog import AUTO_DB_RETRY, SuiteController  # noqa: E402
from mintsec.services.containment import ContainmentError  # noqa: E402
from mintsec.update_check import RELEASES_PAGE  # noqa: E402
from mintsec.user_dirs import user_dirs  # noqa: E402
from mintsec_ui.a11y import set_accessible  # noqa: E402
from mintsec_ui.actions import run_ui_task  # noqa: E402
from mintsec_ui.desktop_notify import DesktopNotifier  # noqa: E402
from mintsec_ui.dialogs.confirm import ask_action_confirmation  # noqa: E402
from mintsec_ui.dialogs.damaged_documents import DamagedDocumentsDialog  # noqa: E402
from mintsec_ui.dialogs.error_dialog import show_error_dialog  # noqa: E402
from mintsec_ui.dialogs.first_run import FirstRunDialog  # noqa: E402
from mintsec_ui.dialogs.pause_protection import PauseProtectionDialog  # noqa: E402
from mintsec_ui.dialogs.paused_app import PausedAppDialog  # noqa: E402
from mintsec_ui.dialogs.quarantine_restore import confirm_quarantine  # noqa: E402
from mintsec_ui.i18n import localize_text, set_language, tr  # noqa: E402
from mintsec_ui.pages.activity import ActivityPage  # noqa: E402
from mintsec_ui.pages.home import HomePage  # noqa: E402
from mintsec_ui.pages.module_detail import ModuleDetailPage  # noqa: E402
from mintsec_ui.pages.notifications import NotificationsPage  # noqa: E402
from mintsec_ui.pages.protections import ProtectionsPage  # noqa: E402
from mintsec_ui.pages.quarantine import QuarantinePage  # noqa: E402
from mintsec_ui.pages.recovery import RecoveryPage  # noqa: E402
from mintsec_ui.pages.scans import ScansPage, summarize_scan_result  # noqa: E402
from mintsec_ui.pages.settings import SettingsPage  # noqa: E402
from mintsec_ui.theme import ThemeManager  # noqa: E402
from mintsec_ui.tray import NodusGuardTray  # noqa: E402
from mintsec_ui.watchers import DownloadWatcher, RemovableMediaWatcher  # noqa: E402
from mintsec_ui.widgets import (  # noqa: E402
    ASSETS_DIR,
    friendly_module_name,
    install_app_icon,
    make_illustration,
    trim_pixbuf_cache,
)

NAV_ITEMS = (
    ("home", "nav.home", "go-home-symbolic"),
    ("scans", "nav.scans", "system-search-symbolic"),
    ("quarantine", "nav.quarantine", "folder-locked-symbolic"),
    ("protections", "nav.protections", "security-high-symbolic"),
    ("recovery", "nav.recovery", "document-revert-symbolic"),
    ("activity", "nav.activity", "view-list-symbolic"),
)

_ALL_NAV_ITEMS = (
    *NAV_ITEMS,
    ("notifications", "nav.notifications", "preferences-system-notifications-symbolic"),
    ("settings", "nav.settings", "emblem-system-symbolic"),
)


_AUTO_SCAN_RETRY_SECONDS = 3600.0
_UPDATE_CHECK_RETRY_SECONDS = 6 * 3600.0
_AUTO_BACKUP_RETRY_SECONDS = 3600.0
_MAX_DOWNLOAD_ATTEMPTS = 3
_DOWNLOAD_RETRY_SECONDS = 300
_FULL_BACKUP_RETRY_SECONDS = 24 * 3600.0
_MAX_SEPARATE_ALERTS = 5
_MAX_PATHS_SHOWN = 12
_DAMAGE_KINDS = ("paused_app", "damaged_documents", "backup_held")


class SuiteWindow(Gtk.ApplicationWindow):
    """Janela principal do NodusGuard com decoração nativa (SSD) e navegação instantânea."""

    def __init__(
        self,
        application: Gtk.Application | None,
        *,
        controller: SuiteController,
        theme_manager: ThemeManager | None = None,
        initial_width: int = 1180,
        initial_height: int = 740,
    ) -> None:
        super().__init__(application=application, title=APP_NAME)
        self.controller = controller
        set_language(self.controller.config_store.load().language)
        install_app_icon()

        self.theme_manager = theme_manager or ThemeManager()
        self.current_page = "home"
        self._is_compact = False
        self._destroyed = False
        self._quitting = False
        self._high_contrast = False
        self._auto_scanning = False
        self._updating_db = False
        # Em memória: com o disco cheio, a tentativa não chega a ser gravada no estado
        self._auto_update_not_before = 0.0
        self._auto_scan_not_before = 0.0
        self._update_check_not_before = 0.0
        self._auto_backup_not_before = 0.0
        self.notifier = DesktopNotifier(controller.config_store)
        self.download_watcher = DownloadWatcher(self._on_downloads_ready)
        self.removable_watcher = RemovableMediaWatcher(self._on_removable_mounted)
        self.document_watcher = DocumentWatcher(self._on_documents_damaged)
        self._watched_folders: list[tuple[str, int, int]] = []
        self._warned_partial_watch = False
        self._warned_partial_downloads = False
        self._scanning_downloads = False
        self._download_attempts: dict[str, int] = {}
        self._use_system_titlebar: bool | None = None
        self._csd_headerbar: Gtk.HeaderBar | None = None
        self._anim_sig: int | None = None
        self._bg_timer_id: int | None = None
        self._activity_pulse_id: int | None = None
        self._activity_seq: int = 0
        self._active_tasks: dict[str, dict[str, Any]] = {}
        self._refresh_activity_tid: str | None = None
        self._cached_statuses: dict[str, Any] | None = None
        self._sidebar_buttons: dict[str, Gtk.Button] = {}
        self._sidebar_labels: dict[str, Gtk.Label] = {}
        self._nav_keys: dict[str, str] = {pid: key for pid, key, _icon in _ALL_NAV_ITEMS}

        logo_file = ASSETS_DIR / "nodusguard_logo.png"
        if logo_file.is_file():
            try:
                self.set_icon_from_file(str(logo_file))
            except Exception:
                pass

        # SSD nativo: não usamos set_titlebar()
        self.set_default_size(initial_width, initial_height)
        self.set_size_request(360, 420)
        self.get_style_context().add_class("mintsec-window")

        root = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        self.add(root)

        # Barra lateral minimalista com marca NodusGuard
        self.sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.sidebar.get_style_context().add_class("mintsec-sidebar")
        self.sidebar.set_size_request(220, -1)

        brand_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        brand_row.get_style_context().add_class("mintsec-brand-row")
        brand_logo = make_illustration(
            "nodusguard_logo.png",
            28,
            fallback_icon="security-high-symbolic",
        )
        brand_logo.set_valign(Gtk.Align.CENTER)
        b_title = Gtk.Label(label=APP_NAME, xalign=0.0)
        b_title.set_valign(Gtk.Align.CENTER)
        b_title.get_style_context().add_class("mintsec-brand-title")
        brand_row.pack_start(brand_logo, False, False, 0)
        brand_row.pack_start(b_title, True, True, 0)
        self.sidebar.pack_start(brand_row, False, False, 0)

        top_sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        top_sep.get_style_context().add_class("mintsec-divider")
        self.sidebar.pack_start(top_sep, False, False, 6)

        for page_id, key, icon_name in NAV_ITEMS:
            btn, lbl = self._make_nav_button(page_id, tr(key), icon_name)
            self.sidebar.pack_start(btn, False, False, 0)
            self._sidebar_buttons[page_id] = btn
            self._sidebar_labels[page_id] = lbl

        footer_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        footer_row.get_style_context().add_class("mintsec-sidebar-footer")

        self.bell_btn = Gtk.Button()
        self.bell_btn.get_style_context().add_class("mintsec-sidebar-bell")
        bell_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        bell_icon = Gtk.Image.new_from_icon_name(
            "preferences-system-notifications-symbolic", Gtk.IconSize.MENU
        )
        bell_icon.set_pixel_size(16)
        self.bell_count_lbl = Gtk.Label(label="0")
        bell_box.pack_start(bell_icon, False, False, 0)
        bell_box.pack_start(self.bell_count_lbl, False, False, 0)
        self.bell_btn.add(bell_box)
        self.bell_btn.connect("clicked", lambda *_: self.navigate_to("notifications"))

        settings_btn, settings_lbl = self._make_nav_button(
            "settings", tr("nav.settings"), "emblem-system-symbolic"
        )
        footer_row.pack_start(self.bell_btn, False, False, 0)
        footer_row.pack_start(settings_btn, True, True, 0)
        self.sidebar.pack_end(footer_row, False, False, 0)
        self._sidebar_buttons["settings"] = settings_btn
        self._sidebar_labels["settings"] = settings_lbl

        bot_sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        bot_sep.get_style_context().add_class("mintsec-divider")
        self.sidebar.pack_end(bot_sep, False, False, 6)

        root.pack_start(self.sidebar, False, False, 0)

        # Área principal serena
        self.content_wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.content_wrap.get_style_context().add_class("mintsec-content")
        self.content_wrap.set_margin_top(16)
        self.content_wrap.set_margin_bottom(14)
        self.content_wrap.set_margin_start(22)
        self.content_wrap.set_margin_end(22)
        root.pack_start(self.content_wrap, True, True, 0)

        # Cabeçalho limpo: Menu (compacto) + Título + Sino + Menu discreto (⋯)
        header_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        header_row.get_style_context().add_class("mintsec-header")

        self.menu_btn = Gtk.MenuButton()
        menu_inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        menu_inner.pack_start(
            Gtk.Image.new_from_icon_name("open-menu-symbolic", Gtk.IconSize.MENU),
            False,
            False,
            0,
        )
        self._menu_btn_lbl = Gtk.Label(label=tr("win.menu"))
        menu_inner.pack_start(self._menu_btn_lbl, False, False, 0)
        menu_inner.show_all()
        self.menu_btn.add(menu_inner)
        self.menu_btn.set_no_show_all(True)
        set_accessible(self.menu_btn, tr("win.menu_a11y"), tr("win.menu_desc"))
        self._build_compact_menu_popover()
        header_row.pack_start(self.menu_btn, False, False, 0)

        self.page_title_lbl = Gtk.Label(label=tr("page.home"), xalign=0.0)
        self.page_title_lbl.get_style_context().add_class("mintsec-page-title")
        header_row.pack_start(self.page_title_lbl, True, True, 0)

        self.more_btn = Gtk.MenuButton()
        self.more_btn.get_style_context().add_class("mintsec-icon-btn")
        self.more_btn.set_image(
            Gtk.Image.new_from_icon_name("view-more-symbolic", Gtk.IconSize.MENU)
        )
        set_accessible(self.more_btn, tr("win.more_a11y"), tr("win.more_desc"))
        self._build_more_popover()
        header_row.pack_start(self.more_btn, False, False, 0)

        self.content_wrap.pack_start(header_row, False, False, 0)

        # Barra discreta de progresso global (oculta quando ociosa; 0 repinturas paradas)
        self.activity_bar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.activity_bar.get_style_context().add_class("mintsec-activity-bar")
        self.activity_bar.set_no_show_all(True)
        act_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.activity_lbl = Gtk.Label(label="", xalign=0.0)
        self.activity_lbl.set_ellipsize(3)  # Pango.EllipsizeMode.END
        self.activity_lbl.get_style_context().add_class("mintsec-caption")
        self.activity_meta_lbl = Gtk.Label(label="", xalign=1.0)
        self.activity_meta_lbl.get_style_context().add_class("mintsec-muted")
        act_top.pack_start(self.activity_lbl, True, True, 0)
        act_top.pack_start(self.activity_meta_lbl, False, False, 0)
        self.activity_progress = Gtk.ProgressBar()
        self.activity_progress.get_style_context().add_class("mintsec-activity-progress")
        self.activity_progress.set_pulse_step(0.14)
        self.activity_bar.pack_start(act_top, False, False, 0)
        self.activity_bar.pack_start(self.activity_progress, False, False, 0)
        self.content_wrap.pack_start(self.activity_bar, False, False, 0)

        # Faixa discreta durante verificação em andamento
        self.active_scan_btn = Gtk.Button()
        self.active_scan_btn.get_style_context().add_class("mintsec-banner-active")
        self.active_scan_btn.set_no_show_all(True)
        self.active_scan_lbl = Gtk.Label(label="", xalign=0.0)
        self.active_scan_btn.add(self.active_scan_lbl)
        self.active_scan_btn.connect("clicked", lambda *_: self.navigate_to("scans", tab="scan"))
        set_accessible(
            self.active_scan_btn,
            tr("win.active_scan_a11y"),
            tr("win.active_scan_desc"),
        )
        self.content_wrap.pack_start(self.active_scan_btn, False, False, 0)

        # Área rolável plana + Stack sem transição custosa nem animação de overlay scrollbar
        self.scroller = Gtk.ScrolledWindow()
        self.scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.scroller.set_shadow_type(Gtk.ShadowType.NONE)
        self.scroller.set_overlay_scrolling(False)
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.NONE)
        self.stack.set_vhomogeneous(False)
        self.stack.set_hhomogeneous(False)
        self.scroller.add(self.stack)
        self.content_wrap.pack_start(self.scroller, True, True, 0)

        self.home_page = HomePage(self)
        self.scans_page = ScansPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.protections_page = ProtectionsPage(self)
        self.module_detail_page = ModuleDetailPage(self)
        self.recovery_page = RecoveryPage(self)
        self.activity_page = ActivityPage(self)
        self.notifications_page = NotificationsPage(self)
        self.settings_page = SettingsPage(self)

        self.pages: dict[str, Any] = {
            "home": self.home_page,
            "scans": self.scans_page,
            "quarantine": self.quarantine_page,
            "protections": self.protections_page,
            "module_detail": self.module_detail_page,
            "recovery": self.recovery_page,
            "activity": self.activity_page,
            "notifications": self.notifications_page,
            "settings": self.settings_page,
        }
        for page_id, widget in self.pages.items():
            self.stack.add_named(widget, page_id)

        self.tray = NodusGuardTray(
            on_open=self.open_home_from_tray,
            on_pause=self.open_pause_dialog,
            on_resume=self.resume_protection,
            on_settings=lambda: (self.present_from_tray(), self.navigate_to("settings", tab="general")),
            on_toggle_dnd=self.set_do_not_disturb,
            on_toggle_game_mode=self.set_game_mode,
            on_about=lambda: (self.present_from_tray(), self.navigate_to("settings", tab="about")),
            on_quit=self.quit_application,
        )

        gtk_settings = Gtk.Settings.get_default()
        if gtk_settings is not None:
            self._anim_sig = gtk_settings.connect(
                "notify::gtk-enable-animations", lambda *_: self._sync_animations_pref()
            )

        self.connect("size-allocate", self._on_size_allocate)
        self.connect("delete-event", self._on_delete_event)
        self.connect("destroy", self._on_destroy)
        self.apply_titlebar_preference(self.controller.config_store.load().use_system_titlebar)
        self.show_all()
        self.apply_theme()
        self._update_nav_highlight("home")
        self._update_compact_mode(initial_width)

        if self.controller.is_live_host_runner:
            try:
                self.controller.clear_until_restart_pause_on_startup()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.controller.sync_autostart()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.controller.ensure_default_automation()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.controller.antimalware.sync_user_timers()
            except Exception as exc:  # noqa: BLE001
                self.controller.log_event("ERROR", "antimalware", str(exc), source="systemd")
            self.removable_watcher.start()
            self._sync_download_watcher()
            self.sync_document_watcher()
            self._bg_timer_id = GLib.timeout_add_seconds(60, self._on_periodic_tick)
            self._refresh_bell()
            self.home_page.refresh(statuses=None)
            self.sync_tray(statuses=None)
            self._schedule_async_refresh(force=True)
        else:
            self.refresh_all()

    def _on_delete_event(self, *_args: object) -> bool:
        if getattr(self, "tray", None) is not None and self.tray.has_active_backend and not self._quitting:
            self.hide()
            self.home_page.set_animations_active(False)
            self._release_memory()
            return True
        return False

    @staticmethod
    def _release_memory() -> bool:
        """Devolve ao sistema o que só a janela aberta usava."""
        trim_pixbuf_cache()
        gc.collect()
        try:
            ctypes.CDLL(None).malloc_trim(0)
        except AttributeError:
            pass  # só existe na glibc
        return False

    def _on_destroy(self, *_args: object) -> None:
        self._destroyed = True
        if self._bg_timer_id is not None:
            GLib.source_remove(self._bg_timer_id)
            self._bg_timer_id = None
        if self._activity_pulse_id is not None:
            GLib.source_remove(self._activity_pulse_id)
            self._activity_pulse_id = None
        self.download_watcher.stop()
        self.document_watcher.stop()
        self.removable_watcher.stop()
        self.notifier.close()
        self._active_tasks.clear()
        gtk_settings = Gtk.Settings.get_default()
        if gtk_settings is not None and self._anim_sig is not None:
            try:
                gtk_settings.disconnect(self._anim_sig)
            except Exception:  # noqa: BLE001
                pass
            self._anim_sig = None
        if getattr(self, "tray", None) is not None:
            self.tray.destroy()
        self.scans_page.cancel_post_action_countdown()
        self.scans_page.cancel_scan()
        self._csd_headerbar = None
        self.theme_manager.cleanup()

    def _make_nav_button(self, page_id: str, label: str, icon_name: str) -> tuple[Gtk.Button, Gtk.Label]:
        btn = Gtk.Button()
        btn.get_style_context().add_class("mintsec-sidebar-btn")
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        icon = Gtk.Image.new_from_icon_name(icon_name, Gtk.IconSize.MENU)
        icon.set_pixel_size(16)
        lbl = Gtk.Label(label=label, xalign=0.0)
        box.pack_start(icon, False, False, 0)
        box.pack_start(lbl, True, True, 0)
        btn.add(box)
        set_accessible(btn, label, tr("win.nav_open_desc", label=label))
        btn.connect("clicked", lambda *_: self.navigate_to(page_id))
        return btn, lbl

    def _build_compact_menu_popover(self) -> None:
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.set_margin_top(8)
        box.set_margin_bottom(8)
        box.set_margin_start(8)
        box.set_margin_end(8)
        for page_id, key, icon_name in _ALL_NAV_ITEMS:
            btn, _lbl = self._make_nav_button(page_id, tr(key), icon_name)
            btn.connect("clicked", lambda *_: popover.popdown())
            box.pack_start(btn, False, False, 0)
        box.show_all()
        popover.add(box)
        self.menu_btn.set_popover(popover)

    def _build_more_popover(self) -> None:
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.set_margin_top(8)
        box.set_margin_bottom(8)
        box.set_margin_start(8)
        box.set_margin_end(8)

        actions = (
            (tr("win.refresh_now"), "view-refresh-symbolic", lambda: self.refresh_all(force=True)),
            (tr("win.initial_setup"), "security-high-symbolic", self.open_first_run_wizard),
            (tr("nav.settings"), "emblem-system-symbolic", lambda: self.navigate_to("settings")),
        )
        for label, icon_name, callback in actions:
            btn = Gtk.Button()
            btn.get_style_context().add_class("mintsec-ghost-btn")
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            ic = Gtk.Image.new_from_icon_name(icon_name, Gtk.IconSize.MENU)
            row.pack_start(ic, False, False, 0)
            row.pack_start(Gtk.Label(label=label, xalign=0.0), True, True, 0)
            btn.add(row)
            set_accessible(btn, label, label)
            btn.connect(
                "clicked",
                lambda _b, cb=callback: (popover.popdown(), cb()),
            )
            box.pack_start(btn, False, False, 0)
        box.show_all()
        popover.add(box)
        self.more_btn.set_popover(popover)

    def apply_language(self) -> None:
        """Atualiza idioma ao vivo em toda a janela e em todas as páginas."""
        cfg = self.controller.config_store.load()
        set_language(cfg.language)

        for page_id, btn in self._sidebar_buttons.items():
            label = tr(self._nav_keys[page_id])
            self._sidebar_labels[page_id].set_text(label)
            set_accessible(btn, label, tr("win.nav_open_desc", label=label))

        self._menu_btn_lbl.set_text(tr("win.menu"))
        set_accessible(self.menu_btn, tr("win.menu_a11y"), tr("win.menu_desc"))
        set_accessible(self.more_btn, tr("win.more_a11y"), tr("win.more_desc"))
        set_accessible(self.active_scan_btn, tr("win.active_scan_a11y"), tr("win.active_scan_desc"))

        self._build_compact_menu_popover()
        self._build_more_popover()
        self._update_current_page_title()

        for page in self.pages.values():
            if hasattr(page, "apply_language"):
                page.apply_language()

        if getattr(self, "tray", None) is not None:
            self.tray.apply_language()
            self.sync_tray_activity()  # as linhas da verificação e do "e mais" no idioma novo

        self.refresh_all(force=False)

    def _current_page_title_text(self) -> str:
        if self.current_page == "module_detail":
            mod_id = self.module_detail_page.current_module_id
            return friendly_module_name(mod_id, self.controller.manifests[mod_id].display_name)
        return tr(f"page.{self.current_page}")

    def _update_current_page_title(self) -> None:
        title = self._current_page_title_text()
        self.page_title_lbl.set_text(title)
        if self._csd_headerbar is not None:
            self._csd_headerbar.set_subtitle(title)

    def _build_csd_headerbar(self) -> Gtk.HeaderBar:
        hb = Gtk.HeaderBar()
        hb.get_style_context().add_class("mintsec-csd-headerbar")
        hb.set_show_close_button(True)
        hb.set_title(APP_NAME)
        hb.set_subtitle(self._current_page_title_text())
        hb.show_all()
        return hb

    def apply_titlebar_preference(self, use_system_titlebar: bool | None = None) -> None:
        """Alterna dinamicamente entre barra de título do sistema (SSD) e HeaderBar integrada (CSD)."""
        desired = (
            bool(use_system_titlebar)
            if use_system_titlebar is not None
            else bool(self.controller.config_store.load().use_system_titlebar)
        )
        if self._use_system_titlebar is desired:
            return

        was_realized = bool(self.get_realized())
        was_visible = bool(self.get_visible())
        pos = self.get_position() if was_realized else None
        size = self.get_size() if was_realized else None
        was_maximized = bool(self.is_maximized()) if (was_realized and was_visible) else False

        if was_realized:
            if was_visible:
                self.hide()
            self.unrealize()

        if desired:
            self.set_titlebar(None)
            self.set_decorated(True)
            self._csd_headerbar = None
        else:
            hb = self._build_csd_headerbar()
            self.set_titlebar(hb)
            self._csd_headerbar = hb

        self._use_system_titlebar = desired

        if was_realized:
            if size is not None:
                self.resize(max(360, int(size[0])), max(420, int(size[1])))
            if was_visible:
                self.show()
                if was_maximized:
                    self.maximize()
                elif pos is not None:
                    self.move(int(pos[0]), int(pos[1]))
                self.present()
            self._sync_animations_pref()

    def _update_nav_highlight(self, page_id: str) -> None:
        active_nav = "protections" if page_id == "module_detail" else page_id
        for nav_id, btn in self._sidebar_buttons.items():
            ctx = btn.get_style_context()
            if nav_id == active_nav:
                ctx.add_class("mintsec-active-nav")
            else:
                ctx.remove_class("mintsec-active-nav")
        bell_ctx = self.bell_btn.get_style_context()
        if page_id == "notifications":
            bell_ctx.add_class("mintsec-active-nav")
        else:
            bell_ctx.remove_class("mintsec-active-nav")

    def _sync_animations_pref(self) -> None:
        gtk_settings = Gtk.Settings.get_default()
        anim_enabled = True
        if gtk_settings is not None:
            try:
                anim_enabled = bool(gtk_settings.get_property("gtk-enable-animations"))
            except Exception:  # noqa: BLE001
                anim_enabled = True
        if anim_enabled and not self._high_contrast:
            self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            self.stack.set_transition_duration(160)
        else:
            self.stack.set_transition_type(Gtk.StackTransitionType.NONE)
            self.stack.set_transition_duration(0)
        self.home_page.set_animations_active(
            self.current_page == "home"
            and self.get_visible()
            and not self._high_contrast
            and anim_enabled
        )

    def apply_theme(self) -> None:
        cfg = self.controller.config_store.load()
        info = self.theme_manager.apply(
            theme_mode=cfg.theme_mode,
            theme_preset=cfg.theme_preset,
            probe_widget=self,
            screen=self.get_screen(),
        )
        self._high_contrast = info.mode == "high_contrast"
        self.home_page.set_high_contrast(self._high_contrast)
        self._sync_animations_pref()

    def _can_animate_ui(self) -> bool:
        gtk_settings = Gtk.Settings.get_default()
        anim_enabled = True
        if gtk_settings is not None:
            try:
                anim_enabled = bool(gtk_settings.get_property("gtk-enable-animations"))
            except Exception:  # noqa: BLE001
                anim_enabled = True
        return anim_enabled and not self._high_contrast

    def _stop_activity_pulse(self) -> None:
        if self._activity_pulse_id is not None:
            GLib.source_remove(self._activity_pulse_id)
            self._activity_pulse_id = None

    def _pulse_activity_bar(self) -> bool:
        if (
            self._destroyed
            or not self.activity_bar.get_visible()
            or not self._active_tasks
            or not self._can_animate_ui()
        ):
            self._activity_pulse_id = None
            return False
        if not any(t.get("fraction") is None for t in self._active_tasks.values()):
            self._activity_pulse_id = None
            return False
        self.activity_progress.pulse()
        return True

    def sync_tray_activity(self) -> None:
        """Repete na dica do ícone da bandeja o que está em andamento, com a janela aberta ou não."""
        if self._destroyed or getattr(self, "tray", None) is None:
            return
        scans_page = getattr(self, "scans_page", None)
        lines = [line] if scans_page is not None and (line := scans_page.tray_activity()) else []
        for task in self._active_tasks.values():
            if task["category"] == "refresh":
                continue  # conferência rotineira de poucos segundos, após quase toda ação
            text, fraction = task["label"], task["fraction"]
            lines.append(f"{text} {round(min(1.0, fraction) * 100)}%" if fraction else text)
        self.tray.set_activity(lines)

    def _render_activity_bar(self) -> None:
        if self._destroyed:
            return
        self.sync_tray_activity()
        if not self._active_tasks:
            self._stop_activity_pulse()
            self.activity_bar.hide()
            return

        tasks = list(self._active_tasks.values())
        cur = tasks[-1]
        extra = len(tasks) - 1
        label = str(cur.get("label") or "")
        if extra > 0:
            label = f"{label} {tr('win.activity_more', count=extra)}"
        self.activity_lbl.set_text(label)

        frac = cur.get("fraction")
        if frac is not None:
            clamped = max(0.0, min(1.0, float(frac)))
            self.activity_progress.set_fraction(clamped)
            self.activity_meta_lbl.set_text(f"{int(round(clamped * 100))}%")
        else:
            self.activity_meta_lbl.set_text("")
            self.activity_progress.pulse()

        self.activity_lbl.show()
        self.activity_meta_lbl.show()
        self.activity_progress.show()
        for ch in self.activity_bar.get_children():
            ch.show()
        self.activity_bar.show()

        needs_pulse = any(t.get("fraction") is None for t in tasks)
        if needs_pulse and self._can_animate_ui():
            if self._activity_pulse_id is None:
                self._activity_pulse_id = GLib.timeout_add(160, self._pulse_activity_bar)
        else:
            self._stop_activity_pulse()

    def begin_activity(
        self,
        label: str,
        *,
        category: str = "app",
        fraction: float | None = None,
        log: bool = True,
    ) -> str:
        """Registra tarefa em andamento e exibe barra discreta de progresso global."""
        self._activity_seq += 1
        tid = f"task-{self._activity_seq}"
        self._active_tasks[tid] = {
            "label": str(label),
            "category": str(category),
            "fraction": fraction,
        }
        if log:
            try:
                self.controller.log_event("INFO", category, label, source="ui")
            except Exception:  # noqa: BLE001
                pass
        self._render_activity_bar()
        return tid

    def update_activity(
        self,
        task_id: str | None,
        *,
        label: str | None = None,
        fraction: float | None = None,
    ) -> None:
        if not task_id or task_id not in self._active_tasks:
            return
        entry = self._active_tasks[task_id]
        if label is not None:
            entry["label"] = str(label)
        if fraction is not None:
            entry["fraction"] = float(fraction)
        self._render_activity_bar()

    def end_activity(
        self,
        task_id: str | None,
        *,
        status: str = "ok",
        detail: str = "",
    ) -> None:
        if not task_id:
            return
        entry = self._active_tasks.pop(task_id, None)
        if entry is not None and status != "ok":
            lvl = "ERROR" if status == "error" else "WARNING"
            try:
                self.controller.log_event(
                    lvl,
                    str(entry.get("category") or "app"),
                    f"{entry.get('label', '')}: {status}",
                    details=detail,
                    source="ui",
                )
            except Exception:  # noqa: BLE001
                pass
        self._render_activity_bar()

    def show_error(
        self,
        error: Exception | str,
        *,
        operation: str = "",
        source: str = "NodusGuard",
        title: str | None = None,
    ) -> None:
        """Registra erro nos logs do aplicativo e exibe diálogo claro e acionável."""
        from mintsec_ui.i18n import get_language

        report = build_error_report(error, operation=operation, lang=get_language())
        try:
            self.controller.log_event(
                "ERROR",
                operation or "error",
                report.summary,
                details=report.technical_details,
                source=source,
            )
            if getattr(self, "settings_page", None) is not None:
                self.settings_page.refresh_logs()
        except Exception:  # noqa: BLE001
            pass
        show_error_dialog(
            self,
            error,
            operation=operation,
            source=source,
            title=title,
            open_logs_cb=lambda: self.navigate_to("settings", tab="logs"),
        )

    def set_active_scan_banner(self, visible: bool, text: str) -> None:
        if visible:
            self.active_scan_lbl.set_text(text)
            self.active_scan_lbl.show()
            self.active_scan_btn.show()
        else:
            self.active_scan_btn.hide()
        self.sync_tray_activity()

    def _schedule_async_refresh(self, *, force: bool = False) -> None:
        if self._destroyed:
            return
        if not self.controller.is_live_host_runner:
            statuses = self.controller.all_statuses(use_cache=not force)
            self._apply_async_statuses(statuses)
            return

        if self._refresh_activity_tid is None:
            self._refresh_activity_tid = self.begin_activity(
                tr("win.activity_refresh"),
                category="refresh",
                fraction=0.0,
                log=force,
            )
        tid = self._refresh_activity_tid

        def _on_prog(done: int, total: int, mid: str) -> None:
            def _apply_p() -> bool:
                if self._destroyed:
                    return False
                frac = float(done) / float(max(1, total))
                lbl = (
                    tr(
                        "win.activity_refresh_mod",
                        name=friendly_module_name(mid, mid),
                    )
                    if mid
                    else tr("win.activity_refresh")
                )
                self.update_activity(tid, label=lbl, fraction=frac)
                return False

            GLib.idle_add(_apply_p)

        def _bg_done(statuses: dict[str, Any]) -> None:
            if not self._destroyed:
                GLib.idle_add(self._on_async_statuses_ready, statuses)

        self.controller.refresh_statuses_async(_bg_done, force=force, on_progress=_on_prog)

    def _on_async_statuses_ready(self, statuses: dict[str, Any]) -> bool:
        tid = self._refresh_activity_tid
        self._refresh_activity_tid = None
        if tid is not None:
            self.end_activity(tid)
        if self._destroyed:
            return False
        if statuses:
            self._apply_async_statuses(statuses)
        return False

    def _apply_async_statuses(self, statuses: dict[str, Any]) -> None:
        self._cached_statuses = statuses
        self._refresh_bell()
        self.sync_tray(statuses=statuses)
        page_widget = self.pages.get(self.current_page)
        if page_widget is not None:
            self._invoke_page_refresh(page_widget, statuses=statuses)

    @staticmethod
    def _invoke_page_refresh(page_widget: Any, statuses: dict[str, Any] | None) -> None:
        if statuses is None:
            try:
                page_widget.refresh(statuses=None)
            except TypeError:
                page_widget.refresh()
        else:
            try:
                page_widget.refresh(statuses=statuses)
            except TypeError:
                page_widget.refresh()

    def navigate_to(self, page_id: str, *, tab: str | None = None, path: str | None = None) -> None:
        if page_id not in self.pages:
            return
        self.current_page = page_id
        self.stack.set_visible_child_name(page_id)
        self._update_current_page_title()
        self._update_nav_highlight(page_id)

        vadj = self.scroller.get_vadjustment()
        if vadj is not None and vadj.get_value() != 0.0:
            vadj.set_value(0.0)

        if page_id == "scans" and tab:
            self.scans_page.select_tab(tab)
        elif page_id == "recovery":
            self.recovery_page.select_tab(tab or "files", path=path)
        elif page_id == "activity" and tab:
            self.activity_page.select_tab(tab)
        elif page_id == "settings" and tab:
            self.settings_page.select_tab(tab)

        self._sync_animations_pref()

        if self.controller.is_live_host_runner:
            cached = self._cached_statuses or self.controller.get_cached_statuses()
            self._invoke_page_refresh(self.pages[page_id], statuses=cached)
            if self.controller.get_cached_statuses(max_age_secs=15.0) is None:
                self._schedule_async_refresh(force=False)
        else:
            self.pages[page_id].refresh()
        self._refresh_bell()

    def open_module_detail(self, module_id: str) -> None:
        cached = (
            (self._cached_statuses or self.controller.get_cached_statuses())
            if self.controller.is_live_host_runner
            else None
        )
        self.module_detail_page.load_module(module_id, statuses=cached)
        self.current_page = "module_detail"
        self.stack.set_visible_child_name("module_detail")
        self._update_current_page_title()
        self._update_nav_highlight("module_detail")
        self._sync_animations_pref()
        vadj = self.scroller.get_vadjustment()
        if vadj is not None and vadj.get_value() != 0.0:
            vadj.set_value(0.0)
        self._refresh_bell()
        if self.controller.is_live_host_runner and self.controller.get_cached_statuses(max_age_secs=15.0) is None:
            self._schedule_async_refresh(force=False)

    def apply_module_status(self, module_id: str, new_status: Any) -> None:
        """Reflete imediatamente o estado retornado por enable/disable sem snap-back do Switch."""
        if self.controller.is_live_host_runner:
            base = dict(self._cached_statuses or self.controller.get_cached_statuses() or {})
            base[module_id] = new_status
            self._cached_statuses = base
        for page in (self.home_page, self.protections_page):
            page._last_render_sig = None
        self._refresh_bell()
        page_widget = self.pages.get(self.current_page)
        if page_widget is not None:
            self._invoke_page_refresh(
                page_widget,
                statuses=self._cached_statuses if self.controller.is_live_host_runner else None,
            )
        if self.controller.is_live_host_runner:
            self.controller.invalidate_cache(module_id)
            self._schedule_async_refresh(force=True)

    def refresh_all(self, *, force: bool = True) -> None:
        self._refresh_bell()
        if self.controller.is_live_host_runner:
            self.sync_tray(statuses=self._cached_statuses)
            page_widget = self.pages.get(self.current_page)
            if page_widget is not None:
                self._invoke_page_refresh(page_widget, statuses=self._cached_statuses)
            if force:
                self.controller.invalidate_cache()
                self._schedule_async_refresh(force=True)
            return

        self.sync_tray()
        page_widget = self.pages.get(self.current_page)
        if page_widget is not None:
            page_widget.refresh()

    def sync_tray(self, statuses: dict[str, Any] | None = None) -> None:
        if getattr(self, "tray", None) is None:
            return
        cfg = self.controller.config_store.load()
        paused = cfg.is_protection_paused_now()
        resolved = statuses if statuses is not None else (
            self._cached_statuses
            if self.controller.is_live_host_runner
            else self.controller.all_statuses(use_cache=True)
        )
        if resolved is None:
            health = "paused" if paused else ("alert" if self.controller.pending_store.count_open() > 0 else "ok")
            rec_cnt = 1 if health != "ok" else 0
        else:
            recs = self.controller.get_protection_recommendations(statuses=resolved, cfg=cfg)
            health = self.controller.get_overall_health(statuses=resolved, cfg=cfg)
            rec_cnt = len(recs)
        self.tray.update_status(
            health,
            paused=paused,
            dnd=cfg.do_not_disturb,
            game_mode=cfg.game_mode,
            rec_count=rec_cnt,
        )

    def present_from_tray(self) -> None:
        self.show()
        self.deiconify()
        self.present_with_time(Gdk.CURRENT_TIME)
        self._sync_animations_pref()

    def open_home_from_tray(self) -> None:
        """Ao clicar com o botão esquerdo na bandeja, abre sempre a página inicial."""
        self.present_from_tray()
        self.navigate_to("home")

    def open_pause_dialog(self) -> None:
        self.present_from_tray()
        dlg = PauseProtectionDialog(self)
        resp = dlg.run()
        mode, minutes = dlg.get_selection()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK:
            self.controller.pause_protection(mode=mode, minutes=minutes)
            self.refresh_all(force=False)

    def resume_protection(self) -> None:
        self.controller.resume_protection()
        self.refresh_all(force=False)

    def set_do_not_disturb(self, enabled: bool) -> None:
        self.controller.config_store.update(do_not_disturb=bool(enabled))
        self.notifications_page._last_sig = None
        self.settings_page.refresh()
        self.refresh_all(force=False)

    def set_game_mode(self, enabled: bool) -> None:
        self.controller.config_store.update(game_mode=bool(enabled))
        self.notifications_page._last_sig = None
        self.settings_page.refresh()
        self.refresh_all(force=False)

    def trigger_db_update(self, *, busy_widget: Any = None) -> None:
        if self._updating_db:
            return
        self._updating_db = True
        home_btn = getattr(self.home_page, "update_db_btn", None)
        if home_btn is not None:
            home_btn.set_sensitive(False)
        extra_btn = (
            busy_widget
            if isinstance(busy_widget, Gtk.Widget) and busy_widget is not home_btn
            else None
        )

        def _cleanup_buttons() -> None:
            self._updating_db = False
            if home_btn is not None:
                home_btn.set_sensitive(True)

        def _on_success(res: dict[str, Any]) -> None:
            _cleanup_buttons()
            ok = bool(res.get("ok"))
            if not ok:
                err_txt = str(res.get("stderr") or res.get("stdout") or "freshclam failed").strip()
                self.scans_page.scan_status_lbl.set_text(
                    tr("win.db_update_failed", err=err_txt)
                )
                self.show_error(
                    err_txt,
                    operation=tr("win.activity_update_db"),
                    source="FreshClam",
                )
            else:
                self.scans_page.scan_status_lbl.set_text(tr("win.db_update_done"))
                if hasattr(self.home_page, "invalidate_render_cache"):
                    self.home_page.invalidate_render_cache()
            self.refresh_all(force=True)

        def _on_error(exc: Exception) -> None:
            _cleanup_buttons()
            err_text = format_error_message(exc)
            self.scans_page.scan_status_lbl.set_text(
                tr("win.db_update_failed", err=err_text)
            )
            self.show_error(
                exc,
                operation=tr("win.activity_update_db"),
                source="FreshClam",
            )
            self.refresh_all(force=True)

        run_ui_task(
            self,
            self.controller.update_antimalware_signatures,
            on_success=_on_success,
            on_error=_on_error,
            busy_widget=extra_btn,
            activity_label=tr("win.activity_update_db"),
            category="antimalware",
        )

    def _on_periodic_tick(self) -> bool:
        if self._destroyed:
            self._bg_timer_id = None
            return False
        try:
            self._run_periodic_tasks()
        except Exception as exc:  # noqa: BLE001 - uma falha não pode desligar cópias e verificações automáticas
            self.controller.log_event("ERROR", "refresh", format_error_message(exc), source="ui")
        return True

    def _run_periodic_tasks(self) -> None:
        if self.controller.check_pause_expiry():
            self.refresh_all(force=False)
        self._sync_download_watcher()
        self.sync_document_watcher()
        self.notify_new_threats()
        now = time.monotonic()
        if (
            now >= self._update_check_not_before
            and self._network_available()
            and self.controller.is_app_update_check_due()
        ):
            self._update_check_not_before = now + _UPDATE_CHECK_RETRY_SECONDS
            self._start_app_update_check()
        if (
            now >= self._auto_backup_not_before
            and not self.recovery_page.busy
            and not self.has_open_dialog()
            and self.controller.is_auto_backup_due()
        ):
            self._auto_backup_not_before = now + _AUTO_BACKUP_RETRY_SECONDS
            self._start_auto_backup()
        if self._updating_db:
            return  # a verificação espera a base nova
        if (
            now >= self._auto_update_not_before
            and self._network_available()
            and self.controller.is_auto_db_update_due()
        ):
            self._auto_update_not_before = now + AUTO_DB_RETRY.total_seconds()
            self._start_auto_db_update()
            return
        if (
            not self.scans_page._scanning
            and not self._auto_scanning
            and now >= self._auto_scan_not_before
            and self.controller.is_auto_scan_due()
        ):
            self._start_auto_scan()

    @staticmethod
    def _network_available() -> bool:
        return bool(Gio.NetworkMonitor.get_default().get_network_available())

    def _start_auto_db_update(self) -> None:
        """Busca assinaturas novas sem senha nem diálogos; o resultado aparece nos logs."""
        self._updating_db = True
        home_btn = getattr(self.home_page, "update_db_btn", None)
        if home_btn is not None:
            home_btn.set_sensitive(False)

        def _finished(_result: Any) -> None:
            self._updating_db = False
            if home_btn is not None:
                home_btn.set_sensitive(True)
            if hasattr(self.home_page, "invalidate_render_cache"):
                self.home_page.invalidate_render_cache()
            self.refresh_all(force=True)

        run_ui_task(
            self,
            self.controller.run_auto_db_update,
            on_success=_finished,
            on_error=_finished,
            activity_label=tr("win.activity_update_db"),
            category="antimalware",
        )

    def _start_auto_scan(self) -> None:
        self._auto_scanning = True

        def _finished(outcome: ScanResult | Exception) -> None:
            self._auto_scanning = False
            if isinstance(outcome, ScanResult):
                needs_review = bool(outcome.detections or outcome.incomplete)
                self.controller.log_event(
                    "WARNING" if needs_review else "INFO",
                    "antimalware",
                    summarize_scan_result(outcome),
                    source="clamscan",
                )
            else:
                self._auto_scan_not_before = time.monotonic() + _AUTO_SCAN_RETRY_SECONDS
            self.notify_new_threats(getattr(outcome, "detections_omitted", 0))
            self.refresh_all(force=True)

        run_ui_task(
            self,
            lambda on_progress: self._scan_in_background(on_progress, scope="quick"),
            on_success=_finished,
            on_error=_finished,
            activity_label=tr("win.activity_auto_scan"),
            category="antimalware",
            pass_progress=True,
            start_fraction=None,
        )

    def _scan_in_background(
        self, on_progress: Callable[[int, int, str], None] | None, **scan: Any
    ) -> ScanResult:
        """Verificação sem a página de verificações, informando cada ponto percentual."""
        if on_progress is not None:
            last = [0]

            def _stats(stats: dict[str, Any]) -> None:
                percent = int(stats.get("percent", 0.0))
                if stats.get("phase") == "scanning" and percent > last[0]:
                    last[0] = percent
                    on_progress(percent, 100, "")

            scan["on_stats"] = _stats
        return self.controller.antimalware.run_scan(initiated_by="schedule", **scan)

    # --- Avisos na tela, downloads, dispositivos externos e versão nova ---

    def notify_new_threats(self, omitted: int = 0) -> None:
        """Avisa na tela sobre ameaças ainda não anunciadas; ``omitted`` são as que passaram do limite da lista."""
        store = self.controller.pending_store
        fresh = [
            p for p in store.list_open() if p.kind == "quarantine_detection" and not p.metadata.get("notified")
        ]
        if not fresh or self.notifier.is_suppressed():
            return
        review = {"review": (tr("notify.review"), self._open_notifications)}
        grouped = self.controller.config_store.load().notifications_grouped
        if len(fresh) == 1 or (not grouped and len(fresh) <= _MAX_SEPARATE_ALERTS):
            sent = [
                self.notifier.send(
                    subject=f"threat:{item.pending_id}",
                    title=tr("notify.threat_title"),
                    body=tr(
                        "notify.threat_body",
                        name=item.app_name,
                        det=str(item.metadata.get("detection_name") or item.evidence),
                    ),
                    actions=review,
                    critical=True,
                )
                for item in fresh
            ]
        else:
            sent = [
                self.notifier.send(
                    subject="threats",
                    title=tr("notify.threats_title", count=len(fresh) + omitted),
                    body=tr("notify.threats_body", names=", ".join(p.app_name for p in fresh[:3]))
                    + (f" {tr('notify.scan_again')}" if omitted else ""),
                    actions=review,
                    critical=True,
                )
            ] * len(fresh)
        for item, ok in zip(fresh, sent, strict=True):
            if ok:
                store.mark_notified(item.pending_id, item.affected_paths)

    def _open_notifications(self) -> None:
        self.present_from_tray()
        self.navigate_to("notifications")

    def _sync_download_watcher(self) -> None:
        """Liga ou desliga a vigia de Downloads conforme as opções atuais."""
        cfg = self.controller.config_store.load()
        wanted = (
            cfg.download_protection_enabled
            and not cfg.is_protection_paused_now()
            and self.controller.antimalware.runner.which("clamscan") is not None
        )
        if wanted:
            self.download_watcher.start()
            if not self.download_watcher.is_complete and not self._warned_partial_downloads:
                self._warned_partial_downloads = self.notifier.send(
                    subject="downloads-partial",
                    title=tr("notify.downloads_partial_title"),
                    body=tr("notify.downloads_partial_body"),
                )
        else:
            self.download_watcher.stop()

    def sync_document_watcher(self) -> None:
        """Mantém a vigia de documentos conforme as opções e as pastas atuais."""
        if self.controller.containment.settle_closed():
            self.refresh_all(force=False)
        self._announce_damage()
        cfg = self.controller.config_store.load()
        paths: list[str] = []
        if cfg.pause_policy != "off" and not cfg.is_protection_paused_now():
            paths = [str(p) for p in user_dirs("DOCUMENTS", "DESKTOP", "PICTURES", "VIDEOS", "MUSIC", "DOWNLOAD")]
            paths += [p for p in self.controller.recovery.source_paths() if p not in paths and os.path.isdir(p)]
        # Uma pasta trocada por outra de mesmo nome precisa ser vigiada de novo
        repo = str(self.controller.recovery.current_config().get("repo_path") or "")
        ignored = "" if is_remote(repo) else repo
        folders = []
        for path in paths:
            with contextlib.suppress(OSError):
                info = os.stat(path)
                folders.append((path, info.st_dev, info.st_ino))
        if folders:
            folders.append((ignored, 0, 0))
        if folders != self._watched_folders or (folders and not self.document_watcher.active):
            self.document_watcher.stop()
            self._watched_folders = folders
            if folders:
                self.document_watcher.start(paths, ignored=ignored)
        elif not self.document_watcher.is_complete and not self._warned_partial_watch:
            self._warned_partial_watch = self.notifier.send(
                subject="documents-partial",
                title=tr("notify.watch_partial_title"),
                body=tr("notify.watch_partial_body"),
            )

    def document_watch_status(self) -> str:
        """Situação da vigia de documentos, como chave de tradução."""
        if not self._watched_folders:
            return "settings.watch_off"
        if not self.document_watcher.active:
            return "settings.watch_failed"
        return "settings.watch_on" if self.document_watcher.is_complete else "settings.watch_partial"

    def has_open_dialog(self) -> bool:
        return any(w.get_modal() and w.get_visible() for w in Gtk.Window.list_toplevels())

    def _on_documents_damaged(self, report: DamageReport) -> None:
        """Roda na linha de execução da vigia: a pausa não pode esperar pela interface."""
        try:
            if self.controller.containment.handle_damage(report) is not None:
                GLib.idle_add(self._show_damage)
        except Exception as exc:  # noqa: BLE001 - sem espaço para guardar o aviso, por exemplo
            GLib.idle_add(self._show_unsaved_damage, report, format_error_message(exc))

    def _show_unsaved_damage(self, report: DamageReport, problem: str) -> bool:
        self.controller.log_event("ERROR", "recovery", problem, source="document_watch")
        self.notifier.send(
            subject="damage",
            title=localize_text("Seus documentos estão sendo embaralhados"),
            body="\n".join(display_path(path) for path in report.paths[:3]),
            critical=True,
            urgent=True,
        )
        return False

    def _show_damage(self) -> bool:
        if not self._destroyed:
            self._announce_damage()
            self.refresh_all(force=False)
        return False

    def _announce_damage(self) -> None:
        store = self.controller.pending_store
        for item in store.list_open():
            if item.kind not in _DAMAGE_KINDS or item.metadata.get("notified"):
                continue
            review = (tr("notify.review"), lambda pending_id=item.pending_id: self._review_from_notification(pending_id))
            sent = self.notifier.send(
                subject=f"damage:{item.pending_id}",
                title=localize_text(item.title),
                body=f"{localize_text(item.app_name)}: {localize_text(item.evidence)}".removeprefix(": "),
                actions={"default": review, "review": review},
                critical=True,
                urgent=True,
            )
            if sent:
                store.mark_notified(item.pending_id, item.affected_paths)

    def _review_from_notification(self, pending_id: str) -> None:
        self.present_from_tray()
        if self.has_open_dialog():
            return  # o usuário já está decidindo algo; a pendência continua no sino
        self.open_pending_review(pending_id)

    def _review_damage(self, decision: Any) -> None:
        containment = self.controller.containment
        dialog = DamagedDocumentsDialog(self, decision, can_pause=containment.can_pause(decision))
        dialog.run()
        choice = dialog.choice
        dialog.destroy()
        if choice == "pause":
            try:
                self.open_pending_review(containment.pause(decision).pending_id)
            except ContainmentError as exc:
                self.show_error(exc, operation=tr("damage.pause"))
        elif choice == "recover":
            self._on_open_incident_recovery(decision, False)
        elif choice == "mine":
            if decision.kind == "backup_held":
                self.navigate_to("recovery", tab="files")
                self.recovery_page.start_backup(accept_changes=int(decision.metadata.get("total") or 0))
            else:
                containment.allow(decision)
                self.controller.pending_store.resolve(decision.pending_id, resolution="reviewed")
        elif choice == "solved":
            self.controller.pending_store.resolve(decision.pending_id, resolution="reviewed")

    def _on_downloads_ready(self, paths: list[str]) -> bool:
        if self._scanning_downloads or self._updating_db or self.controller.config_store.load().game_mode:
            return False
        self._scanning_downloads = True

        def _finished(outcome: ScanResult | Exception) -> None:
            self._scanning_downloads = False
            names = ", ".join(display_path(Path(p).name) for p in paths[:5])
            error = outcome if isinstance(outcome, Exception) else outcome.error_message
            if error:
                self.controller.log_event("ERROR", "antimalware", str(error), details=names, source="clamscan")
                self._retry_downloads(paths, names)
                return
            for path in paths:
                self._download_attempts.pop(path, None)
            self.controller.log_event(
                "WARNING" if outcome.detections or outcome.incomplete else "INFO",
                "antimalware",
                summarize_scan_result(outcome),
                details=names,
                source="clamscan",
            )
            if outcome.detections:
                self.notify_new_threats(outcome.detections_omitted)
                self.refresh_all(force=False)
            if outcome.unverified_items:
                self._warn_unverified_downloads(names)

        run_ui_task(
            self,
            lambda on_progress: self._scan_in_background(on_progress, scope="download", paths=paths),
            on_success=_finished,
            on_error=_finished,
            activity_label=tr("win.activity_download_scan"),
            category="antimalware",
            pass_progress=True,
            start_fraction=None,
        )
        return True

    def _retry_downloads(self, paths: list[str], names: str) -> None:
        """Um download que o ClamAV não conseguiu ler volta para a fila, nunca some em silêncio."""
        again = []
        for path in paths:
            self._download_attempts[path] = self._download_attempts.get(path, 0) + 1
            if self._download_attempts[path] < _MAX_DOWNLOAD_ATTEMPTS:
                again.append(path)
            else:
                del self._download_attempts[path]
        if len(again) < len(paths):
            self._warn_unverified_downloads(names)
        if again:

            def _requeue() -> bool:
                if self.download_watcher.active:
                    self.download_watcher.add(again)
                return False

            GLib.timeout_add_seconds(_DOWNLOAD_RETRY_SECONDS, _requeue)

    def _warn_unverified_downloads(self, names: str) -> None:
        self.notifier.send(
            subject="downloads-unverified",
            title=tr("notify.unverified_title"),
            body=tr("notify.unverified_body", names=names),
        )

    def _on_removable_mounted(self, name: str, path: str) -> None:
        cfg = self.controller.config_store.load()
        if not cfg.removable_media_prompt or self.controller.antimalware.runner.which("clamscan") is None:
            return

        def _scan() -> None:
            self.present_from_tray()
            self.navigate_to("scans", tab="scan")
            self.scans_page.start_scan("removable", [path])

        self.notifier.send(
            subject=f"media:{path}",
            title=tr("notify.media_title", name=name),
            body=tr("notify.media_body"),
            actions={"default": (tr("notify.media_scan"), _scan), "scan": (tr("notify.media_scan"), _scan)},
        )

    def _start_auto_backup(self) -> None:
        def _ended(error: Exception | None) -> None:
            if error is None:
                self.controller.log_event("INFO", "recovery", "Cópia pessoal concluída", source="restic")
                return
            message = format_error_message(error)
            self.controller.log_event("ERROR", "recovery", message, source="restic")
            if isinstance(error, (DestinationDamaged, SpaceLimitReached, SuspiciousChanges)):
                self._auto_backup_not_before = time.monotonic() + _FULL_BACKUP_RETRY_SECONDS
            if isinstance(error, SuspiciousChanges):
                self._announce_damage()
                return
            self.notifier.send(
                subject="backup-failed",
                title=tr("notify.backup_failed"),
                body=localize_text(message),
                actions={"open": (tr("notify.review"), self._open_backup)},
            )

        self.recovery_page.run_backup(None, on_automatic_end=_ended)

    def _open_backup(self) -> None:
        self.present_from_tray()
        self.navigate_to("recovery", tab="files")

    def _start_app_update_check(self) -> None:
        def _finished(version: Any) -> None:
            if isinstance(version, str):
                self.notifier.send(
                    subject="app-update",
                    title=tr("notify.update_title", version=version),
                    body=tr("notify.update_body"),
                    actions={"open": (tr("notify.update_open"), self.open_releases_page)},
                )
                self.home_page.invalidate_render_cache()
                self.refresh_all(force=False)

        run_ui_task(
            self,
            self.controller.app_updates.check,
            on_success=_finished,
            on_error=_finished,
        )

    def open_releases_page(self) -> None:
        try:
            Gio.AppInfo.launch_default_for_uri(RELEASES_PAGE, None)
        except GLib.Error as exc:
            self.show_error(exc.message, operation=tr("notify.update_open"))

    def quit_application(self) -> None:
        self._quitting = True
        app = self.get_application()
        self.destroy()
        if app is not None:
            app.quit()

    def _refresh_bell(self) -> None:
        count = self.controller.pending_store.count_open()
        self.bell_count_lbl.set_text(str(count))
        ctx = self.bell_btn.get_style_context()
        if count > 0:
            ctx.add_class("mintsec-bell-alert")
        else:
            ctx.remove_class("mintsec-bell-alert")
        set_accessible(
            self.bell_btn,
            tr("win.bell_a11y", count=count),
            tr("win.bell_desc"),
        )
        self.sync_tray(statuses=self._cached_statuses if self.controller.is_live_host_runner else None)

    def open_first_run_wizard(self) -> None:
        dlg = FirstRunDialog(self, self.controller)
        resp = dlg.run()
        pause_pol = dlg.selected_pause_policy()
        en_am = dlg.chk_antimalware.get_active()
        en_fw = dlg.chk_firewall.get_active()
        dlg.destroy()

        if resp == Gtk.ResponseType.HELP:
            self.navigate_to("protections")
        elif resp == Gtk.ResponseType.OK:
            self.controller.complete_first_run(
                pause_policy=pause_pol,
                enable_antimalware=en_am,
                enable_firewall=en_fw,
                deferred=False,
            )
            self.refresh_all(force=True)
        elif resp == Gtk.ResponseType.CANCEL:
            self.controller.complete_first_run(deferred=True)
            self.refresh_all(force=False)

    def open_pending_review(self, pending_id: str) -> None:
        decision = self.controller.pending_store.get(pending_id)
        if decision is None or decision.status != "open":
            self.refresh_all(force=False)
            return
        if decision.kind == "paused_app":
            dlg = PausedAppDialog(
                self,
                controller=self.controller,
                decision=decision,
                on_open_recovery=self._on_open_incident_recovery,
                on_state_changed=lambda: self.refresh_all(force=False),
            )
            dlg.run()
            dlg.destroy()
            self.refresh_all(force=False)
            return

        if decision.kind in _DAMAGE_KINDS:
            self._review_damage(decision)
            self.refresh_all(force=False)
            return

        if decision.kind == "quarantine_detection" and self._review_detection(decision):
            self.refresh_all(force=False)
            return

        approved = ask_action_confirmation(
            self,
            title=decision.title,
            summary=decision.summary,
            actor=decision.module_id,
            evidence=decision.evidence,
            confirm_label=tr("win.pending_resolve_confirm"),
            confirm_effect=tr("win.pending_resolve_effect"),
            cancel_label=tr("win.pending_keep_label"),
            cancel_effect=tr("win.pending_keep_effect"),
        )
        if approved:
            self.controller.pending_store.resolve(decision.pending_id, resolution="reviewed")
            self.refresh_all(force=False)

    def _review_detection(self, decision: Any) -> bool:
        """Oferece a quarentena; devolve False se o usuário preferir manter o arquivo."""
        store = self.controller.pending_store
        for path in decision.affected_paths:
            # Só dá por encerrado o que com certeza foi apagado ou movido. Pasta ausente é um
            # disco desconectado, e um nome ilegível veio de uma versão que não guardava o original.
            if not os.path.lexists(path) and os.path.isdir(os.path.dirname(path)) and "\ufffd" not in path:
                store.settle_path(decision.pending_id, path, resolution="gone")
        current = store.get(decision.pending_id)
        if current is None or current.status != "open":
            return True
        paths = [p for p in current.affected_paths if os.path.lexists(p)]
        if not paths:
            return False
        detection = str(decision.metadata.get("detection_name") or decision.evidence)
        shown = "\n".join(display_path(p) for p in paths[:_MAX_PATHS_SHOWN])
        if len(paths) > _MAX_PATHS_SHOWN:
            shown += "\n" + tr("bk.and_more", count=len(paths) - _MAX_PATHS_SHOWN)
        others = self.controller.antimalware.count_other_names(paths)
        if not confirm_quarantine(self, file_path=shown, detection_name=detection, other_names=others):
            return False
        errors: list[Exception] = []
        for path in paths:
            try:
                self.controller.antimalware.quarantine_file(
                    path, detection_name=detection, confirmed=True, pending_id=decision.pending_id
                )
            except OSError as exc:
                errors.append(exc)
        if errors:
            self.show_error(errors[0], operation=tr("quar.confirm_title"))
        return True

    def _on_open_incident_recovery(self, decision: Any, _full_backup: bool) -> None:
        target = decision.affected_paths[0] if decision.affected_paths else None
        self.navigate_to("recovery", tab="files", path=target)

    def _on_size_allocate(self, _widget: Gtk.Widget, allocation: Gdk.Rectangle) -> None:
        self._update_compact_mode(int(allocation.width))

    def _update_compact_mode(self, width: int) -> None:
        # Considera escala de fonte para entrar em modo compacto se necessário
        pango_ctx = self.get_pango_context()
        font_desc = pango_ctx.get_font_description()
        font_pt = font_desc.get_size() / 1024.0 if font_desc else 10.0
        threshold = 1080 if font_pt <= 11.5 else 1240
        compact = width <= threshold
        if compact == self._is_compact:
            return
        self._is_compact = compact
        if compact:
            self.sidebar.hide()
            self.menu_btn.show()
            self.content_wrap.set_margin_start(12)
            self.content_wrap.set_margin_end(12)
            self.content_wrap.set_margin_top(12)
        else:
            self.menu_btn.hide()
            self.sidebar.show()
            self.content_wrap.set_margin_start(22)
            self.content_wrap.set_margin_end(22)
            self.content_wrap.set_margin_top(16)
        self.home_page.set_compact(compact)
