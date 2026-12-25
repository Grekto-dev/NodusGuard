"""Tela de cópias pessoais com GTK e restic reais: configurar, calcular, copiar, apagar e automatizar."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

_SCRIPT = r"""
import os, tempfile, time
from pathlib import Path
from unittest import mock
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk
Gtk.init([])

from mintsec.config import ConfigStore
from mintsec.contracts import ModuleState
from mintsec.history import HistoryStore
from mintsec.incident import IncidentManager
from mintsec.pending import PendingStore
from mintsec.services.catalog import SuiteController
from mintsec_ui.i18n import tr
from mintsec_ui.dialogs import backup_copies
from mintsec_ui.pages import recovery as page_module
from mintsec_ui.window import SuiteWindow

PASSWORD = "senha de teste"
base = Path(tempfile.mkdtemp())
docs = base / "Meus documentos"
docs.mkdir()
(docs / "carta.txt").write_text("carta\n" * 5000)
(docs / "foto.bin").write_bytes(os.urandom(3_000_000))

def pump(until=lambda: False, seconds=60.0):
    end = time.monotonic() + seconds
    ctx = GLib.MainContext.default()
    while time.monotonic() < end:
        while ctx.pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False

ctrl = SuiteController(
    config_store=ConfigStore(base / "settings.json"),
    pending_store=PendingStore(base / "pending.json"),
    history_store=HistoryStore(base / "history.db"),
    incident_manager=IncidentManager(base / "incidents"),
    data_dir=base / "data",
)
ctrl.config_store.update(first_run_completed=True, language=os.environ.get("UI_LANG", "pt_BR"),
    auto_quick_scan_enabled=False, auto_db_update_enabled=False, app_update_check_enabled=False,
    download_protection_enabled=False)

class Keyring(dict):
    save = dict.__setitem__
    load = dict.get
    def forget(self, repo):
        self.pop(repo, None)

ctrl.recovery.secrets = Keyring()
win = SuiteWindow(None, controller=ctrl, initial_width=1280, initial_height=1000)
win.show_all()
win.navigate_to("recovery", tab="files")
pump(seconds=1.5)
page = win.recovery_page
options = page.options
feedback = page.files_feedback.get_text
idle = lambda: not page.busy
page._ask_password = lambda title, creating=False: asked.append(creating) or PASSWORD
asked = []

# 1. Sem destino, nada acontece além da orientação
assert not page.btn_cancel.get_visible()
page.btn_backup_now.clicked()
assert feedback() == tr("bk.need_destination") and not asked

# 2. Destino e opções; atualizar a tela não apaga o que está sendo digitado
page.repo_entry.set_text("/tmp/ainda digitando")
page.refresh()
assert page.repo_entry.get_text() == "/tmp/ainda digitando"
repo = base / "disco" / "copias"
repo.parent.mkdir()
page.repo_entry.set_text(str(repo))
page._save_repo_btn.clicked()
page._on_option_changed(include_paths=[str(docs)])
options.limit_combo.set_active_id("5")
options.retention_combo.set_active_id("long")
options.max_file_combo.set_active_id("500")
options.schedule_combo.set_active_id("1")
options.skip_switch.set_active(False)
state = ctrl.recovery._load_state()
assert (state["limit_gb"], state["retention"], state["max_file_mb"], state["schedule_days"], state["skip_rebuildable"]) == (5, "long", 500, 1, False), state
assert state["include_paths"] == [str(docs)]
before = ctrl.history_store.query(module_id="recovery", limit=50)
page.refresh(); pump(seconds=1.0)
assert len(ctrl.history_store.query(module_id="recovery", limit=50)) == len(before), "mostrar valores nao grava"
options.add_folder(str(docs / "sub"))
assert ctrl.recovery._load_state()["include_paths"] == [str(docs)], "subpasta seria redundante"

# 3. Calcular espaço não cria cópia
page.btn_estimate.clicked()
assert page.busy and page.btn_cancel.get_visible() and not page.btn_backup_now.get_sensitive()
assert pump(idle), "calculo nao terminou"
assert asked == [True] and "(2 " in feedback(), feedback()
assert ctrl.recovery.list_snapshots(password=PASSWORD) == []

# 4. Copiar
page.btn_backup_now.clicked()
assert pump(idle)
assert asked == [True, False], asked
assert len(ctrl.recovery.list_snapshots(password=PASSWORD)) == 1, feedback()
pump(seconds=1.0)
assert "de 5 GiB" in page.space_lbl.get_text() or "of 5 GiB" in page.space_lbl.get_text(), page.space_lbl.get_text()

# 5. Automático: confere e guarda a senha, e a agenda respeita o intervalo
options.auto_switch.set_active(True)
assert pump(idle)
pump(lambda: options.auto_switch.get_active(), 5)
assert ctrl.recovery.saved_password() == PASSWORD
assert ctrl.recovery.query_status().state == ModuleState.ATIVO
assert not ctrl.is_auto_backup_due()
ctrl.recovery._update_state(last_backup_at="2020-01-01T00:00:00+00:00")
assert ctrl.is_auto_backup_due()
ctrl.config_store.update(game_mode=True); assert not ctrl.is_auto_backup_due()
ctrl.config_store.update(game_mode=False)
win._on_periodic_tick()
assert page.busy, "a copia vencida deveria comecar"
assert pump(idle)
assert not ctrl.is_auto_backup_due()
assert ctrl.history_store.query(module_id="recovery", limit=1)[0].actor == "suite"

# 6. Falha automática avisa uma vez e espera antes de repetir
sent = []
win.notifier.send = lambda **kw: sent.append(kw["body"]) or True
ctrl.recovery._update_state(last_backup_at="2020-01-01T00:00:00+00:00")
with mock.patch.object(ctrl.recovery, "_limit_bytes", return_value=1000):
    (docs / "nova.bin").write_bytes(os.urandom(2_000_000))
    win._auto_backup_not_before = 0.0
    win._on_periodic_tick()
    assert pump(idle)
    win._on_periodic_tick()
    assert not page.busy
assert len(sent) == 1, sent

# 7. Apagar pela lista
class Dialog:
    def __init__(self, _parent, snapshots, *, can_delete):
        assert can_delete
        self.choice = ("delete", snapshots[0])
    def run(self): pass
    def destroy(self): pass
count = len(ctrl.recovery.list_snapshots(password=PASSWORD))
with mock.patch.object(page_module, "BackupCopiesDialog", Dialog), mock.patch.object(page_module, "ask_action_confirmation", return_value=True):
    page.btn_copies.clicked()
    assert pump(lambda: feedback().startswith(tr("bk.deleted", size="@").split("@")[0])), feedback()
    pump(idle)
assert len(ctrl.recovery.list_snapshots(password=PASSWORD)) == count - 1

# 8. Diálogo real com as cópias, e recuperação sem travar a janela
snapshots = ctrl.recovery.list_snapshots(password=PASSWORD) or [mock.Mock(created_at="2026-01-01T00:00:00+00:00", paths=["/a"])]
dialog = backup_copies.BackupCopiesDialog(win, snapshots, can_delete=False)
assert len(dialog.rows.get_children()) == len(snapshots)
dialog.destroy()
page.btn_backup_now.clicked(); assert pump(idle)
out = base / "recuperado"
with mock.patch.object(page_module, "choose_folder", return_value=str(out)):
    page.btn_restore_other.clicked()
    assert page.busy and pump(idle)
assert sorted(p.name for p in out.rglob("*") if p.is_file()) == ["carta.txt", "foto.bin", "nova.bin"], feedback()

# 9. Desligar esquece a senha e mantém as cópias
options.auto_switch.set_active(False)
assert ctrl.recovery.saved_password() is None and not ctrl.recovery.secrets
assert ctrl.recovery.query_status().state == ModuleState.DESATIVADO
assert ctrl.recovery.list_snapshots(password=PASSWORD)

assert backup_copies.password_problem("", None) and backup_copies.password_problem("curta", "curta")
assert backup_copies.password_problem("bem comprida", "diferente") and not backup_copies.password_problem("bem comprida", "bem comprida")

shot = os.environ.get("UI_SHOT")
if shot:
    page.setup_expander.set_expanded(True)
    pump(seconds=1.5)
    window = win.get_window()
    from gi.repository import Gdk
    Gdk.pixbuf_get_from_window(window, 0, 0, window.get_width(), window.get_height()).savev(shot, "png", [], [])
win.destroy()
pump(seconds=0.2)
print("BACKUP_UI_OK")
"""


@unittest.skipUnless(shutil.which("restic") and shutil.which("Xephyr"), "restic ou Xephyr ausente")
class BackupUiTests(unittest.TestCase):
    def test_backup_page_end_to_end(self) -> None:
        number = next(d for d in range(146, 190) if not Path(f"/tmp/.X11-unix/X{d}").exists())
        display = f":{number}"
        xephyr = subprocess.Popen(
            ["Xephyr", display, "-screen", "1300x1060", "-ac", "-noreset"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            socket = Path(f"/tmp/.X11-unix/X{number}")
            for _ in range(50):
                if socket.exists():
                    break
                time.sleep(0.1)
            with tempfile.TemporaryDirectory() as tmp:
                env = {
                    **os.environ,
                    "DISPLAY": display,
                    "MINTSEC_DISABLE_TRAY": "1",
                    "PYTHONPATH": str(REPO_ROOT / "src"),
                    "TMPDIR": tmp,
                    "XDG_CONFIG_HOME": f"{tmp}/config",
                    "XDG_DATA_HOME": f"{tmp}/data",
                    "XDG_STATE_HOME": f"{tmp}/state",
                    "XDG_CACHE_HOME": f"{tmp}/cache",
                    "HOME": f"{tmp}/home",
                }
                res = subprocess.run(
                    [sys.executable, "-c", _SCRIPT], env=env, capture_output=True, text=True, timeout=240
                )
            self.assertIn("BACKUP_UI_OK", res.stdout, res.stdout + res.stderr)
        finally:
            xephyr.terminate()
            xephyr.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
