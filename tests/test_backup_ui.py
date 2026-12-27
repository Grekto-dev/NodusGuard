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
import os, tempfile, threading, time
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
from mintsec_ui.dialogs import backup_choice, backup_password
from mintsec_ui.pages import recovery as page_module
from mintsec_ui.window import SuiteWindow

PASSWORD = "senha de teste"
base = Path(tempfile.mkdtemp())
docs = base / "Meus documentos"
docs.mkdir()
(docs / "carta.txt").write_text("carta\n" * 5000)
(docs / "foto.bin").write_bytes(os.urandom(3_000_000))
(docs / "filme.MP4").write_bytes(os.urandom(1_500_000))
(docs / "pasta").mkdir()
(docs / "pasta" / "a.txt").write_text("a")
(docs / "pasta" / "b.txt").write_text("b")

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
assert page.busy, "o limite recomendado depende do disco escolhido"
assert pump(idle)
state = ctrl.recovery._load_state()
assert state["mode"] == "recommended" and state["limit_gb"] >= 1, state
assert options.mode_buttons["recommended"].get_active()
page.on_option_changed(include_paths=[str(docs)])
assert options.mode_buttons["manual"].get_active(), "mudar uma opcao passa ao manual"
options.spins["limit_gb"].set_value(5)
options.spins["max_file_mb"].set_value(500)
options.spins["schedule_days"].set_value(1)
options.combos["retention"].set_active_id("custom")
options.switches["skip_rebuildable"].set_active(False)
assert options.spins["limit_gb"].get_value() == 5, "atualizar a tela nao desfaz o que esta sendo digitado"
assert pump(lambda: not options._typing, 5)
assert options.keep_box.get_visible()
options.keep_spins["daily"].set_value(3)
options.flush()
state = ctrl.recovery._load_state()
assert (state["limit_gb"], state["retention"], state["max_file_mb"], state["schedule_days"], state["skip_rebuildable"]) == (5, "custom", 500, 1, False), state
assert state["keep"]["daily"] == 3 and state["include_paths"] == [str(docs)], state
before = ctrl.history_store.query(module_id="recovery", limit=50)
page.refresh(); pump(seconds=1.0)
assert len(ctrl.history_store.query(module_id="recovery", limit=50)) == len(before), "mostrar valores nao grava"

# 2b. Voltar ao recomendado guarda as escolhas manuais, e o manual as devolve
options.mode_buttons["recommended"].set_active(True)
assert pump(idle)
state = ctrl.recovery._load_state()
assert state["mode"] == "recommended" and state["include_paths"] == [] and state["keep"]["daily"] == 7, state
options.mode_buttons["manual"].set_active(True)
state = ctrl.recovery._load_state()
assert state["mode"] == "manual" and state["include_paths"] == [str(docs)] and state["keep"]["daily"] == 3, state

# 2b2. Clicar em Recomendado logo depois de digitar nao e desfeito pelo que estava pendente
options.spins["limit_gb"].set_value(6)
options.mode_buttons["recommended"].set_active(True)
assert not options.pages["what"].get_sensitive(), "opcao mudada durante o calculo se perderia"
assert pump(idle); pump(seconds=1.0)
assert ctrl.recovery._load_state()["mode"] == "recommended" and not options._typing
options.mode_buttons["manual"].set_active(True)
state = ctrl.recovery._load_state()
assert state["limit_gb"] == 6 and state["include_paths"] == [str(docs)], state
page.on_option_changed(limit_gb=5)

# 2b3. Um valor recusado impede a copia de comecar com a regra antiga
for spin in options.keep_spins.values(): spin.set_value(0)
page.btn_backup_now.clicked()
assert not page.busy and feedback(), "a copia nao pode comecar"
options.keep_spins["daily"].set_value(3); assert options.flush()

# 2c. Regras de nome e tipo; uma regra invalida nao entra e e explicada
options.pattern_entry.set_text("rascunho*"); options.pattern_entry.activate()
options.pattern_entry.set_text("a/b"); options.pattern_entry.activate()
assert "a/b" in feedback() and options.pattern_entry.get_text() == "a/b", feedback()
options.type_checks["videos"].set_active(True)
state = ctrl.recovery._load_state()
assert state["exclude_patterns"] == ["rascunho*"] and state["exclude_types"] == ["videos"], state

# 2c2. Selecao rapida marca e desmarca de uma vez, sem mexer no resto
def preset(name):
    return next(c for child in options.preset_box.get_children() for c in [child.get_child()] if c.get_label() == tr("bk.preset_" + name))
keys = str(Path.home() / ".ssh")
preset("keys").clicked()
assert ctrl.recovery._load_state()["include_paths"] == sorted([str(docs), keys])
assert preset("keys").get_active()
preset("keys").clicked()
assert ctrl.recovery._load_state()["include_paths"] == [str(docs)]

# 2d. Arvore: desmarcar um arquivo e marcar tudo de novo
picker = backup_choice.SourcePicker(win, [str(docs)], [])
tree = picker.tree
def row(path):
    found = []
    tree.store.foreach(lambda m, p, i: found.append(p.copy()) if m[i][0] is not None and m[i][0].path == str(path) else None)
    return found[0]
def open_row(path):
    tree.view.expand_row(row(path), False)
    assert pump(lambda: tree.is_loaded(str(path)), 10), path
pump(seconds=0.5)
open_row(docs); open_row(docs / "pasta")
size_col = lambda path: tree.store[row(path)][5]
assert pump(lambda: size_col(docs / "pasta"), 10), "tamanho da pasta"
tree.toggle(tree.store[row(docs / "pasta" / "a.txt")][0])
assert tree.store[row(docs)][3] and tree.store[row(docs / "pasta")][3], "pastas acima ficam parciais"
assert not tree.store[row(docs / "pasta" / "a.txt")][2] and tree.store[row(docs / "pasta" / "b.txt")][2]
shot = os.environ.get("UI_SHOT")
def snap(name, widget):
    if shot:
        from gi.repository import Gdk
        pump(seconds=0.8)
        window = widget.get_window()
        Gdk.pixbuf_get_from_window(window, 0, 0, window.get_width(), window.get_height()).savev(f"{shot}-{name}.png", "png", [], [])
snap("arvore", picker.dialog)
GLib.idle_add(lambda: picker.dialog.response(Gtk.ResponseType.OK) and False)
assert picker.run() == ([str(docs)], [str(docs / "pasta" / "a.txt")])
with mock.patch.object(page_module, "SourcePicker") as fake:
    fake.return_value.run.return_value = ([str(docs)], [str(docs / "pasta" / "a.txt")])
    options.pick_btn.clicked()
assert ctrl.recovery._load_state()["exclude_paths"] == [str(docs / "pasta" / "a.txt")]

# 2e. O que ocupa espaco: deixar de fora direto da lista
def leave_foto(dialog):
    snap("espaco", dialog.dialog)
    dialog.paths.add(str(docs / "foto.bin"))
    dialog.dialog.destroy()
    return dialog.paths, dialog.types
with mock.patch.object(backup_choice.UsageDialog, "run", leave_foto):
    options.analyze_btn.clicked()
    assert pump(idle)
assert ctrl.recovery._load_state()["exclude_paths"] == [str(docs / "foto.bin"), str(docs / "pasta" / "a.txt")]
page.on_option_changed(exclude_paths=[str(docs / "pasta" / "a.txt")])

# 3. Calcular espaço não cria cópia
page.btn_estimate.clicked()
assert page.busy and page.btn_cancel.get_visible() and not page.btn_backup_now.get_sensitive()
assert pump(idle), "calculo nao terminou"
assert asked == [True] and "(3 " in feedback(), feedback()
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

# 7. Copias guardadas: lista, medida, nome, fixar, limpar e apagar
copies = lambda: ctrl.recovery.list_snapshots(password=PASSWORD)
panel = page.copies
assert not panel.is_loaded and not panel.buttons["delete"].get_sensitive()
page.btn_copies.clicked()
assert options.stack.get_visible_child_name() == "copies" and pump(idle)
count = len(copies())
assert count >= 2 and len(panel.rows.get_children()) == count, feedback()
panel.buttons["measure"].clicked(); assert pump(idle)
assert set(panel._sizes) == {s.snapshot_id for s in copies()}
page.on_copies_action("pin", [copies()[0]]); assert pump(idle)
with mock.patch.object(page_module, "ask_copy_name", return_value="Antes, da viagem 100%"):
    page.on_copies_action("name", [copies()[0]]); assert pump(idle)
first = copies()[0]
assert first.pinned and first.name == "Antes, da viagem 100%", first
snap("copias", win)
with mock.patch.object(page_module, "ask_action_confirmation", return_value=False) as ask:
    page.on_option_changed(keep={"last": 1})
    panel.buttons["clean"].clicked(); assert pump(idle)
    assert len(copies()) == count, "sem confirmar, nada e apagado"
panel._selected = {copies()[-1].snapshot_id}; panel._render()
with mock.patch.object(page_module, "ask_action_confirmation", return_value=True):
    panel.buttons["delete"].clicked()
    assert pump(lambda: feedback().startswith(tr("bk.deleted", size="@").split("@")[0])), feedback()
    pump(idle)
assert len(copies()) == count - 1 == len(panel.rows.get_children())
panel.buttons["optimize"].clicked()
assert page.busy and not page.btn_cancel.get_visible(), "o que nao da para cancelar nao oferece cancelar"
assert not page._save_repo_btn.get_sensitive(), "trocar o destino no meio misturaria os dois"
assert pump(idle) and page._save_repo_btn.get_sensitive()
assert len(copies()) == count - 1

# 8. Abrir uma copia e recuperar so o que foi marcado; depois, a copia inteira
page.btn_backup_now.clicked(); assert pump(idle)
assert len(panel.rows.get_children()) == len(copies()), "a lista acompanha a copia nova"
latest = copies()[-1]
browser = backup_choice.CopyBrowser(win, latest, "Copia", lambda f: ctrl.recovery.list_folder(latest.snapshot_id, f, password=PASSWORD))
tree = browser.tree
assert pump(lambda: tree.is_loaded(str(docs)), 20)
assert not browser.dialog.get_widget_for_response(Gtk.ResponseType.OK).get_sensitive()
tree.toggle(tree.store[row(docs)][0]); tree.toggle(tree.store[row(docs / "foto.bin")][0])
snap("abrir", browser.dialog)
GLib.idle_add(lambda: browser.dialog.response(Gtk.ResponseType.OK) and False)
chosen = browser.run()
assert sorted(os.path.basename(p) for p in chosen) == ["carta.txt", "nova.bin", "pasta"], chosen
names = lambda folder: sorted(p.name for p in folder.rglob("*") if p.is_file())
out = base / "parte"
with mock.patch.object(page_module, "choose_folder", return_value=str(out)):
    page._restore(PASSWORD, latest, paths=chosen); assert pump(idle)
assert names(out) == ["b.txt", "carta.txt", "nova.bin"], (names(out), feedback())
out = base / "recuperado"
with mock.patch.object(page_module, "choose_folder", return_value=str(out)):
    page.btn_restore_other.clicked()
    assert page.busy and pump(idle)
assert names(out) == ["b.txt", "carta.txt", "foto.bin", "nova.bin"], (names(out), feedback())

# 9. Desligar esquece a senha e mantém as cópias
options.auto_switch.set_active(False)
assert ctrl.recovery.saved_password() is None and not ctrl.recovery.secrets
assert ctrl.recovery.query_status().state == ModuleState.DESATIVADO
assert ctrl.recovery.list_snapshots(password=PASSWORD)

assert backup_password.password_problem("", None) and backup_password.password_problem("curta", "curta")
assert backup_password.password_problem("bem comprida", "diferente") and not backup_password.password_problem("bem comprida", "bem comprida")

if shot:
    for name in options.pages:
        page._show_section(name)
        pump(seconds=0.5)
        adjustment = page.get_ancestor(Gtk.ScrolledWindow)
        if adjustment is not None:
            adjustment.get_vadjustment().set_value(330)
        snap(name, win)
# 10. Documentos embaralhados: a copia para, o aviso aparece e a decisao e do usuario
from mintsec_ui import window as window_module
from mintsec_ui.dialogs.damaged_documents import DamagedDocumentsDialog
assert win.document_watcher.active, "a vigia comeca com o aplicativo"
ctrl.config_store.update(pause_policy="off"); win.sync_document_watcher()
assert not win.document_watcher.active
sent = []
win.notifier.send = lambda **k: sent.append(k) or True
papers = [docs / f"nota{n}.txt" for n in range(8)]
for paper in papers: paper.write_text("texto comum\n" * 400)
page.on_option_changed(include_paths=[str(docs)])
page.run_backup(PASSWORD); assert pump(idle), feedback()
pump(seconds=1.2)
for paper in papers: paper.write_bytes(b"\x01" + os.urandom(8999))
choices = iter(["later", "mine"])
seen = []
class Choosing(DamagedDocumentsDialog):
    def run(self):
        pump(seconds=0.3)
        assert self.get_focus() is next(iter(self.buttons.values()))
        if shot: snap("dano", self)
        seen.append(list(self.buttons))
        self.buttons[next(choices)].clicked()
window_module.DamagedDocumentsDialog = Choosing
page._password_for = lambda *a, **k: PASSWORD
page.btn_backup_now.clicked(); assert pump(idle)
assert seen == [["recover", "mine", "later"]], seen
held = [p for p in ctrl.pending_store.list_open() if p.kind == "backup_held"]
assert len(held) == 1 and "8" in feedback(), feedback()
win.sync_document_watcher()
assert len(sent) == 1 and sent[0]["urgent"], sent
win.sync_document_watcher(); assert len(sent) == 1, "um aviso so"
win.open_pending_review(held[0].pending_id); assert page.busy and pump(idle), feedback()
assert not ctrl.pending_store.list_open(), feedback()

# 11. Vigia ligada: o programa e pausado, o aviso chega e as decisoes agem no processo de verdade
import subprocess, sys
from mintsec.document_watch import process_state
from mintsec_ui.dialogs.paused_app import PausedAppDialog
for paper in papers: paper.write_text("texto comum\n" * 400)
ctrl.config_store.update(pause_policy="auto_pause", do_not_disturb=True); win.sync_document_watcher()
assert win.document_watcher.active and win.document_watcher.ready.wait(10)
code = "import os,sys,time\nfor p in sys.argv[1:]:\n f=open(p,'r+b',buffering=0); f.write(os.urandom(2400)); time.sleep(.04); f.write(os.urandom(2400)); f.close()\ntime.sleep(60)"
from mintsec.services import containment
send = containment._send  # um engano da vigia não pode pausar um programa de verdade de quem roda o teste
containment._send = lambda ref, number: ref.pid == program.pid and send(ref, number)
program = subprocess.Popen([sys.executable, "-c", code, *map(str, papers)])
assert pump(lambda: any(p.kind == "paused_app" for p in ctrl.pending_store.list_open()), 15)
assert process_state(program.pid) == "T"
assert pump(lambda: len(sent) == 2, 5), sent
paused = ctrl.pending_store.list_open()[0]
assert ctrl.get_home_verdict().severity == "critical"
dialog = PausedAppDialog(win, controller=ctrl, decision=paused); pump(seconds=0.4)
if shot: snap("pausado", dialog)
with mock.patch("mintsec_ui.dialogs.paused_app.ask_action_confirmation", return_value=True):
    dialog.resume_btn.clicked(); assert process_state(program.pid) != "T"
    dialog.destroy()
    assert not ctrl.pending_store.list_open()
program.kill(); program.wait()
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
                for name in ("Documents", "Pictures", ".ssh", ".config"):
                    Path(tmp, "home", name).mkdir(parents=True)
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
                    [sys.executable, "-c", _SCRIPT], env=env, capture_output=True, text=True, timeout=400
                )
            self.assertIn("BACKUP_UI_OK", res.stdout, res.stdout + res.stderr)
        finally:
            xephyr.terminate()
            xephyr.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
