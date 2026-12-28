"""Lista de itens não verificados e atividade do aplicativo na dica do ícone da bandeja."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

_SETUP = r"""
import tempfile, threading, time
from pathlib import Path
from unittest import mock
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk
Gtk.init([])

from mintsec.config import ConfigStore
from mintsec.history import HistoryStore
from mintsec.incident import IncidentManager
from mintsec.pending import PendingStore
from mintsec.runner import CommandResult
from mintsec.services.antimalware import ScanResult
from mintsec.services.catalog import SuiteController
from mintsec_ui.i18n import tr
from mintsec_ui.window import SuiteWindow

class Runner:
    def which(self, name):
        return f"/usr/bin/{name}"
    def run(self, argv, **_kwargs):
        return CommandResult(tuple(str(a) for a in argv), 0, "", "")

def pump(until=lambda: False, seconds=0.3):
    end = time.monotonic() + seconds
    context = GLib.MainContext.default()
    while time.monotonic() < end:
        while context.pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False

base = Path(tempfile.mkdtemp())
ctrl = SuiteController(
    config_store=ConfigStore(base / "settings.json"),
    pending_store=PendingStore(base / "pending.json"),
    history_store=HistoryStore(base / "history.db"),
    incident_manager=IncidentManager(base / "incidents"),
    runner=Runner(),
    data_dir=base / "data",
    clamav_db_dir=base / "clamdb",
)
ctrl.config_store.update(first_run_completed=True, language="pt_BR")
win = SuiteWindow(None, controller=ctrl, initial_width=1100, initial_height=640)
pump()

def result(count, scan_id="s1", cancelled=False):
    return ScanResult(
        scan_id=scan_id, scope="quick", targets=[str(base)], started_at="2026-01-01T10:00:00-03:00",
        finished_at="2026-01-01T10:01:00-03:00", items_scanned=10, incomplete=True, cancelled=cancelled,
        limit_hits=[{"path": f"{base}/arquivo_{n}.npz", "reason": "motivo"} for n in range(count)],
    )

def widgets(root):
    yield root
    if isinstance(root, Gtk.Container):
        for child in root.get_children():
            yield from widgets(child)

def shown_texts():
    return [w.get_text() for w in widgets(win.scans_page.result_box) if isinstance(w, Gtk.Label) and w.get_mapped()]

def listed(name):
    return any(name in text for text in shown_texts())

def toggle_button(count):
    label = tr("scans.unverified_btn", count=count)
    return next(w for w in widgets(win.scans_page.result_box) if isinstance(w, Gtk.Button) and w.get_label() == label)
"""

_UNVERIFIED = r"""
# 1. Ao terminar a verificação, o botão abre e fecha a lista
win.navigate_to("scans", tab="scan")
win.scans_page._on_scan_finished(result(3), None)
pump()
assert not listed("arquivo_0.npz"), "a lista começa fechada"
toggle_button(3).clicked()
pump()
assert listed("arquivo_0.npz") and listed("arquivo_2.npz"), shown_texts()
toggle_button(3).clicked()
pump()
assert not listed("arquivo_0.npz")

# 2. A lista aberta fica à vista, sem o usuário precisar rolar
win.resize(1100, 420)
pump()
win.scroller.get_vadjustment().set_value(0)
toggle_button(3).clicked()
pump()
vadj = win.scroller.get_vadjustment()
_x, top = toggle_button(3).translate_coordinates(win.stack, 0, 0)
assert vadj.get_value() <= top < vadj.get_value() + vadj.get_page_size(), (vadj.get_value(), top)
assert vadj.get_value() > 0, ("a janela baixa do teste exige rolagem", win.get_size(), top, vadj.get_page_size(), vadj.get_upper())

# 3. O que passa do limite mostrado é contado
win.scans_page._on_scan_finished(result(60), None)
toggle_button(60).clicked()
pump()
assert listed("arquivo_49.npz") and not listed("arquivo_50.npz")
assert tr("scans.more_unverified", count=10) in shown_texts(), shown_texts()

# 4. Acima do que é guardado, a linha de resumo vale pelos itens que representa
big = result(60)
big.limit_hits.append({"path": "…", "reason": "+240 item(ns) acima de limite omitido(s)."})
win.scans_page._on_scan_finished(big, None)
toggle_button(300).clicked()
pump()
assert tr("scans.more_unverified", count=250) in shown_texts(), shown_texts()
assert not listed("omitido"), shown_texts()
assert "300" in win.scans_page.scan_status_lbl.get_text()
ctrl.antimalware.update_state(last_scan=big.to_dict(), enabled=True)
with mock.patch.object(ctrl.antimalware, "inspect_primary_packages", return_value=(True, "1", "teste", None)):
    assert "teve 300 item(ns)" in ctrl.antimalware.query_status().evidence
win.destroy()
"""

_TRAY = r"""
class Icon:
    def __init__(self):
        self.tooltips, self.icons = [], 0
    def set_tooltip_text(self, text):
        self.tooltips.append(text)
    def set_icon_name(self, _name):
        self.icons += 1
    def set_visible(self, _visible):
        pass

icon = Icon()
win.tray._xapp_icon, win.tray._indicator = icon, None
win.tray._emitted = (None, None)
win.sync_tray()
win.tray.set_activity([])
pump()
idle = icon.tooltips[-1]
assert idle.startswith("NodusGuard") and "\n" not in idle, idle
current = lambda: icon.tooltips[-1]

# 1. Verificação manual, com a janela fechada
scans = win.scans_page
scans._scanning, scans._cancel_event, scans._pause_event = True, threading.Event(), threading.Event()
win.hide()
scans._on_scan_stats({"phase": "counting", "percent": 0.0})
assert current() == idle + "\n" + tr("tray.scan_counting"), current()
icons = icon.icons
scans._on_scan_stats({"phase": "scanning", "percent": 42.7})
assert current() == idle + "\n" + tr("tray.scan_running", pct=43), current()
sent = len(icon.tooltips)
scans._on_scan_stats({"phase": "scanning", "percent": 43.2, "current_path": "/outro"})
assert len(icon.tooltips) == sent, "o mesmo percentual não é reenviado"
assert icon.icons == icons, "o ícone não é reenviado quando só o texto muda"
scans.toggle_pause_scan()
assert current().endswith(tr("tray.scan_paused", pct=43)), current()
scans.toggle_pause_scan()
assert current().endswith(tr("tray.scan_running", pct=43)), current()
scans.cancel_scan()
assert current().endswith(tr("tray.scan_cancelling")), current()
scans._on_scan_finished(result(0, cancelled=True), None)
pump()
assert current() == idle, current()

# 2. Outras tarefas, com percentual quando há um; a conferência das proteções não aparece
task = win.begin_activity("Atualizando definições & <teste>", category="antimalware", log=False)
assert current() == idle + "\nAtualizando definições ＆ ‹teste>", current()
win.update_activity(task, label="Copiando", fraction=0.375)
assert current() == idle + "\nCopiando 38%", current()
refresh = win.begin_activity("Verificando proteções", category="refresh", log=False)
assert "proteções" not in current(), current()
win.end_activity(refresh)
many = [win.begin_activity(f"tarefa {n}", log=False) for n in range(5)]
assert current().count("\n") == 5 and current().endswith(tr("tray.more", count=2)), current()
for tid in [task, *many]:
    win.end_activity(tid)
assert current() == idle, current()

# Mesmo arredondamento da barra (0.29 * 100 é 28.999...)
task = win.begin_activity("Copiando", fraction=0.29, log=False)
assert current().endswith("Copiando 29%"), current()
win.end_activity(task)
scans._scanning, scans._cancel_event = True, threading.Event()
scans._last_stats = {"phase": "scanning", "percent": 57.6}
assert scans.tray_activity() == tr("tray.scan_running", pct=58)

# Trocar o idioma atualiza as linhas na hora
win.sync_tray_activity()
ctrl.config_store.update(language="en")
win.apply_language()
assert "Scanning files: 58%" in current(), current()
ctrl.config_store.update(language="pt_BR")
win.apply_language()
assert "Verificando arquivos: 58%" in current(), current()
scans._scanning = False
win.sync_tray_activity()

# Ayatana: a descrição do ícone acompanha o número de avisos
class Indicator:
    descriptions = []
    def set_icon_full(self, _name, description):
        self.descriptions.append(description)
    def set_title(self, _title):
        pass

win.tray._xapp_icon, win.tray._indicator, win.tray._emitted = None, Indicator(), (None, None)
for count in (2, 5):
    win.tray.update_status("alert", paused=False, dnd=False, game_mode=False, rec_count=count)
assert Indicator.descriptions == [tr("tray.tooltip_alert", count=n) for n in (2, 5)], Indicator.descriptions
win.tray._xapp_icon, win.tray._indicator, win.tray._emitted = icon, None, (None, None)
win.sync_tray()

# 3. Contagem para suspender
scans._start_post_action_countdown("suspend")
assert current().endswith(tr("tray.suspend_in", secs=scans._post_action_remaining)), current()
scans.cancel_post_action_countdown()
assert current() == idle, current()

# 4. Verificação automática e de download em segundo plano informam o percentual
release = threading.Event()

def fake_scan(**kwargs):
    on_stats = kwargs.get("on_stats")
    assert on_stats is not None, kwargs
    on_stats({"phase": "counting", "percent": 0.0})
    on_stats({"phase": "scanning", "percent": 63.2})
    release.wait(10)
    return result(0, scan_id=kwargs["scope"])

with mock.patch.object(type(ctrl), "is_live_host_runner", new=True), \
        mock.patch.object(ctrl.antimalware, "run_scan", side_effect=fake_scan), \
        mock.patch.object(win, "_schedule_async_refresh"):
    for start, key in ((win._start_auto_scan, "win.activity_auto_scan"),
                       (lambda: win._on_downloads_ready([str(base / "a.bin")]), "win.activity_download_scan")):
        release.clear()
        start()
        assert pump(lambda: current().endswith(tr(key) + " 63%"), 5), current()
        release.set()
        assert pump(lambda: "\n" not in current(), 5), current()
win.destroy()
"""


class UnverifiedListAndTrayActivityTests(unittest.TestCase):
    def _run(self, body: str) -> None:
        display = next(
            f":{n}"
            for n in range(150, 179)
            if not Path(f"/tmp/.X{n}-lock").exists() and not Path(f"/tmp/.X11-unix/X{n}").exists()
        )
        xephyr = subprocess.Popen(
            ["Xephyr", display, "-screen", "1280x800", "-ac", "-noreset"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            socket = Path(f"/tmp/.X11-unix/X{display[1:]}")
            for _ in range(50):
                if socket.exists():
                    break
                subprocess.run(["sleep", "0.1"], check=False)
            self.assertTrue(socket.exists(), f"Xephyr failed on {display}")
            env = {**os.environ, "DISPLAY": display, "PYTHONPATH": str(REPO_ROOT / "src")}
            env.pop("WAYLAND_DISPLAY", None)
            done = subprocess.run(
                [sys.executable, "-c", _SETUP + body], env=env, capture_output=True, text=True, timeout=90
            )
            self.assertEqual(done.returncode, 0, done.stderr[-4000:])
        finally:
            xephyr.terminate()
            try:
                xephyr.wait(timeout=3)
            except subprocess.TimeoutExpired:
                xephyr.kill()

    def test_unverified_items_can_be_listed(self) -> None:
        self._run(_UNVERIFIED)

    def test_tray_tooltip_tells_what_the_app_is_doing(self) -> None:
        self._run(_TRAY)


if __name__ == "__main__":
    unittest.main()
