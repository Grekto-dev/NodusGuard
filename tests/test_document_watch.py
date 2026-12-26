"""Vigia de documentos e pausa, com processos e arquivos reais.

Os "ataques" são pequenos roteiros que só gravam bytes aleatórios nos arquivos que o próprio teste criou.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from mintsec import document_watch
from mintsec.config import ConfigStore
from mintsec.document_watch import DamageReport, DocumentWatcher, process_ref, process_state
from mintsec.history import HistoryStore
from mintsec.pending import PendingStore
from mintsec.scrambled import is_scrambled, lost_its_format
from mintsec.services import containment
from mintsec.services.containment import ContainmentError, ContainmentService

_TEXT = "Relatório trimestral com números e observações da equipe.\n" * 200

_IN_PLACE = """
import os, sys, time
for path in sys.argv[1:]:
    with open(path, "r+b", buffering=0) as handle:
        size = os.fstat(handle.fileno()).st_size
        handle.write(os.urandom(size // 2)); time.sleep(0.03); handle.write(os.urandom(size - size // 2))
time.sleep(60)
"""
_RENAMING = """
import os, sys, time
for index, path in enumerate(sys.argv[1:]):
    new = os.path.join(os.path.dirname(path), f"{index:x}.qzx")
    with open(new + ".w", "wb", buffering=0) as handle:
        handle.write(os.urandom(6000)); time.sleep(0.03); handle.write(os.urandom(6000))
    os.rename(new + ".w", new); os.unlink(path)
time.sleep(60)
"""

_TO_ANOTHER_FOLDER = """
import os, sys, time
out = sys.argv[1]
for index, path in enumerate(sys.argv[2:]):
    with open(path, "rb") as source, open(f"{out}/{index}.bin", "wb", buffering=0) as handle:
        size = len(source.read()) + 40
        handle.write(b"\\x01" + os.urandom(size // 2)); time.sleep(0.03); handle.write(os.urandom(size // 2))
    os.unlink(path)
time.sleep(60)
"""


def _noise(size: int) -> bytes:
    """Bytes aleatórios que nunca começam, por acaso, como um arquivo conhecido (1 em 1.800 começaria)."""
    return b"\x01" + os.urandom(size - 1)


class ScrambledTests(unittest.TestCase):
    def test_tells_scrambled_data_from_documents(self) -> None:
        noise = _noise(4096)
        self.assertTrue(is_scrambled(noise))
        self.assertTrue(is_scrambled(_noise(1000)))
        self.assertFalse(is_scrambled(_TEXT.encode()[:4096]))
        self.assertFalse(is_scrambled(b"PK\x03\x04" + noise))
        self.assertFalse(is_scrambled(b""))
        self.assertTrue(lost_its_format("/x/foto.jpg", noise))
        self.assertFalse(lost_its_format("/x/foto.jpg", b"\xff\xd8" + noise))
        self.assertFalse(lost_its_format("/x/dados.bin", noise), "sem formato conhecido, não dá para afirmar")

    def test_media_without_a_plain_signature_is_not_scrambled(self) -> None:
        noise = _noise(4096)
        for start in (b"\xff\xfb\x90\x00", b"\0\0\0\x20ftypisom", b"\xff\x0a", b"wvpk"):
            self.assertFalse(is_scrambled(start + noise), start)


class WatcherCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="mintsec-vigia-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.docs = self.root / "docs"
        (self.docs / "sub").mkdir(parents=True)
        self.files = [self.docs / ("sub" if n % 2 else "") / f"r{n}.txt" for n in range(40)]
        for path in self.files:
            path.write_text(_TEXT)
        self.config = ConfigStore(self.root / "settings.json")
        self.pending = PendingStore(self.root / "pending.json")
        self.service = ContainmentService(
            config_store=self.config, pending_store=self.pending, history_store=HistoryStore(self.root / "h.db")
        )
        self.reports: list[DamageReport] = []
        self.reported = threading.Event()

        def _on_damage(report: DamageReport) -> None:
            self.reports.append(report)
            self.service.handle_damage(report)
            self.reported.set()

        self.watcher = DocumentWatcher(_on_damage)
        self.addCleanup(self.watcher.stop)

    def _watch(self) -> None:
        self.watcher.start([str(self.docs)])
        self.assertTrue(self.watcher.ready.wait(5))

    def _launch(self, script: str, *args: str, **options: Any) -> subprocess.Popen:
        path = self.root / "roteiro.py"
        path.write_text(textwrap.dedent(script))
        process = subprocess.Popen([sys.executable, str(path), *args], **options)

        def _end() -> None:
            process.kill()
            process.wait()

        self.addCleanup(_end)
        return process

    def _intact(self) -> int:
        return sum(path.exists() and path.read_bytes() == _TEXT.encode() for path in self.files)


class WatcherTests(WatcherCase):
    def test_pauses_the_program_and_lets_the_user_decide(self) -> None:
        for name, script in (("no lugar", _IN_PLACE), ("com outro nome", _RENAMING)):
            with self.subTest(name):
                for path in self.files:
                    path.write_text(_TEXT)
                self.reported.clear()
                self.config.update(pause_policy="auto_pause")
                self._watch()
                attack = self._launch(script, *map(str, self.files))
                self.assertTrue(self.reported.wait(10))
                self.assertEqual(process_state(attack.pid), "T")
                intact = self._intact()
                self.assertGreater(intact, 25, "a pausa precisa salvar a maior parte")
                time.sleep(0.3)
                self.assertEqual(self._intact(), intact, "pausado, nada mais muda")
                item = next(i for i in self.pending.list_open() if i.kind == "paused_app")
                self.assertIn("roteiro.py", item.app_name)
                self.assertTrue(set(item.affected_paths) <= set(map(str, self.files)))
                self.service.resume(item)
                self.assertNotEqual(process_state(attack.pid), "T")
                self.service.terminate(item)
                attack.wait(5)
                self.assertTrue(self.service.settle_closed())
                self.assertEqual([i.kind for i in self.pending.list_open()], ["damaged_documents"])
                self.watcher.stop()
                for left in self.pending.list_open():
                    self.pending.resolve(left.pending_id)

    def test_only_warns_unless_pausing_was_chosen(self) -> None:
        self._watch()
        attack = self._launch(_IN_PLACE, *map(str, self.files[:12]))
        self.assertTrue(self.reported.wait(10))
        self.assertNotEqual(process_state(attack.pid), "T")
        item = self.pending.list_open()[0]
        self.assertEqual(item.kind, "damaged_documents")
        self.assertTrue(self.service.can_pause(item))
        paused = self.service.pause(item)
        self.assertEqual(process_state(attack.pid), "T")
        self.assertEqual([i.pending_id for i in self.pending.list_open()], [paused.pending_id])

    def test_warns_when_each_file_comes_from_a_short_process(self) -> None:
        self._watch()
        self._launch(
            """
            import subprocess, sys
            for path in sys.argv[1:]:
                subprocess.run(["dd", "if=/dev/urandom", f"of={path}", "bs=4k", "count=3", "status=none"])
            import time; time.sleep(60)
            """,
            *map(str, self.files),
        )
        self.assertTrue(self.reported.wait(10), "sem identificar o programa, o aviso continua valendo")

    def test_warns_when_originals_are_erased_long_after(self) -> None:
        self._watch()
        for index in range(len(self.files)):
            (self.docs / f"{index:x}.qzx").write_bytes(_noise(9000))
        self.assertFalse(self.reported.wait(4), "arquivos novos, por si, não são dano")
        for path in self.files:
            path.unlink()
        self.assertTrue(self.reported.wait(5), "sem nenhum outro evento depois")

    def test_warns_when_the_replacements_go_to_another_folder(self) -> None:
        out = self.docs / "saida"
        out.mkdir()
        self._watch()
        for index, path in enumerate(self.files):
            (out / f"{index}.bin").write_bytes(_noise(9000))
            path.unlink()
        self.assertTrue(self.reported.wait(5))
        self.assertFalse(self.reports[0].is_certain, "sinal mais fraco: avisa, mas não pausa sozinho")

    def test_pauses_who_reads_the_originals_and_writes_elsewhere(self) -> None:
        self.config.update(pause_policy="auto_pause")
        out = self.docs / "saida"
        out.mkdir()
        self._watch()
        attack = self._launch(_TO_ANOTHER_FOLDER, str(out), *map(str, self.files))
        self.assertTrue(self.reported.wait(10))
        self.assertEqual(process_state(attack.pid), "T")
        self.assertGreater(self._intact(), 20)

    def test_still_warns_when_the_replacements_are_taken_away_at_once(self) -> None:
        out = self.docs / "saida"
        out.mkdir()
        self._watch()
        script = _TO_ANOTHER_FOLDER.replace("time.sleep(60)", "import shutil; shutil.rmtree(out); time.sleep(60)")
        script = script.replace('open(path, "rb") as source, open(', 'open(path, "rb", buffering=0) as source: data = source.read()\n    with open(')
        script = script.replace("len(source.read())", "len(data)")
        self._launch(script, str(out), *map(str, self.files[:8]))
        self.assertTrue(self.reported.wait(5), "os documentos se perderam do mesmo jeito")

    def test_the_backup_destination_is_not_watched(self) -> None:
        repo = self.docs / "copias"
        (repo / "data").mkdir(parents=True)
        self.watcher.start([str(self.docs)], ignored=str(repo))
        self.assertTrue(self.watcher.ready.wait(5))
        (repo / "data" / "ab").mkdir()
        time.sleep(0.2)
        for index, path in enumerate(self.files):
            (repo / "data" / "ab" / f"{index:064x}").write_bytes(_noise(9000))
            path.unlink()
        self.assertFalse(self.reported.wait(3))

    def test_who_reads_mostly_documents_that_stay_is_not_replacing_them(self) -> None:
        backup, attack = document_watch.ProcessRef(1, 1), document_watch.ProcessRef(2, 1)
        sampler = document_watch._WriterSampler()
        sampler._readers = {f"/d/{n}.txt": {backup} | ({attack} if n < 4 else set()) for n in range(12)}
        lost = {f"/d/{n}.txt" for n in range(3)}
        self.assertEqual(sampler.replacers_of(lost, [backup, attack]), [attack])

    def test_a_known_backup_program_is_only_reported(self) -> None:
        self.config.update(pause_policy="auto_pause")
        out = self.docs / "saida"
        out.mkdir()
        self._watch()
        script = "open('/proc/self/comm', 'w').write('restic')\n" + _TO_ANOTHER_FOLDER
        backup = self._launch(script, str(out), *map(str, self.files))
        self.assertTrue(self.reported.wait(10))
        self.assertNotEqual(process_state(backup.pid), "T")

    def test_an_encrypted_vault_receiving_documents_is_not_paused(self) -> None:
        """O cofre grava os arquivos cifrados, mas quem lê e apaga os originais é o gerenciador de arquivos."""
        self.config.update(pause_policy="auto_pause")
        out = self.docs / "cofre"
        out.mkdir()
        self._watch()
        vault = self._launch(
            """
            import os, sys, time
            for index, _line in enumerate(sys.stdin):
                with open(f"{sys.argv[1]}/{index}.c9r", "wb", buffering=0) as handle:
                    handle.write(b"\\x01" + os.urandom(4000)); time.sleep(0.03); handle.write(os.urandom(4000))
            time.sleep(60)
            """,
            str(out),
            stdin=subprocess.PIPE,
        )
        for path in self.files:
            path.read_bytes()
            vault.stdin.write(b"x\n")
            vault.stdin.flush()
            time.sleep(0.04)
            path.unlink()
        self.assertTrue(self.reported.wait(5), "o aviso continua")
        self.assertNotEqual(process_state(vault.pid), "T")
        vault.stdin.close()

    def test_renaming_or_moving_good_documents_is_ignored(self) -> None:
        self._watch()
        for index in range(10):
            (self.docs / f"baixado{index}.bin").write_bytes(_noise(5000))
        (self.docs / "outra").mkdir()
        time.sleep(0.2)
        for path in self.files:
            path.rename(self.docs / "outra" / path.name)
        self.assertFalse(self.reported.wait(3))

    def test_a_failure_while_warning_does_not_end_the_watch(self) -> None:
        self._watch()
        with mock.patch.object(self.service, "handle_damage", side_effect=OSError(28, "sem espaço")) as handler:
            with self.assertLogs("mintsec.document_watch", "ERROR"):
                for path in self.files[:10]:
                    path.write_bytes(_noise(5000))
                deadline = time.monotonic() + 6
                while not handler.called and time.monotonic() < deadline:
                    time.sleep(0.05)
                time.sleep(0.2)
        self.assertTrue(self.watcher.active)
        for path in self.files[10:20]:
            path.write_bytes(_noise(5000))
        self.assertTrue(self.reported.wait(6))

    def test_says_when_it_cannot_watch(self) -> None:
        with mock.patch.object(document_watch, "_MAX_FOLDERS", 1):
            self._watch()
            self.assertFalse(self.watcher.is_complete)
            self.watcher.stop()
        with mock.patch.object(document_watch._libc, "inotify_init1", return_value=-1):
            self.watcher.start([str(self.docs)])
            self.watcher.ready.wait(5)
            self.assertFalse(self.watcher.is_complete)

    def test_pauses_every_process_of_the_program(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        attack = self._launch(
            """
            import os, sys, time
            files = sys.argv[1:]
            for worker in range(4):
                if os.fork() == 0:
                    for path in files[worker::4]:
                        with open(path, "r+b", buffering=0) as handle:
                            handle.write(os.urandom(6000)); time.sleep(0.06); handle.write(os.urandom(6000))
                    time.sleep(60)
                    os._exit(0)
            time.sleep(60)
            """,
            *map(str, self.files),
        )
        self.assertTrue(self.reported.wait(10))
        time.sleep(1.5)
        intact = self._intact()
        self.assertGreater(intact, 0)
        time.sleep(0.5)
        self.assertEqual(self._intact(), intact, "nenhum dos processos continua")
        items = self.pending.list_open()
        self.assertEqual(len(items), 1, "um aviso só, não um por processo")
        self.service.terminate(items[0])
        attack.kill()

    def test_a_program_that_only_keeps_documents_open_is_not_paused(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        code = """
            import sys, time
            held = [open(path, "r+b", buffering=0) for path in sys.argv[1:]]
            other = open("/dev/null", "wb", buffering=0)
            while True:
                other.write(b"x"); time.sleep(0.002)
        """
        editor = subprocess.Popen([sys.executable, "-c", textwrap.dedent(code), *map(str, self.files[:10])])
        self.addCleanup(lambda: (editor.kill(), editor.wait()))
        time.sleep(0.3)
        attack = self._launch(_IN_PLACE, *map(str, self.files))
        self.assertTrue(self.reported.wait(10))
        self.assertEqual((process_state(attack.pid), process_state(editor.pid) != "T"), ("T", True))

    def test_ordinary_work_is_ignored(self) -> None:
        self._watch()
        for path in self.files:
            path.write_text(_TEXT + "nova linha\n")
        for index in range(10):
            (self.docs / f"baixado{index}.bin").write_bytes(_noise(5000))
            (self.docs / f"b{index}.zip").write_bytes(b"PK\x03\x04" + _noise(5000))
        for path in self.files[:3]:
            path.write_bytes(_noise(5000))
        self.assertFalse(self.reported.wait(2.5))

    def test_new_and_moved_folders_are_followed(self) -> None:
        self._watch()
        moved = self.root / "fora"
        moved.mkdir()
        for n in range(6):
            (moved / f"n{n}.txt").write_text(_TEXT)
        moved.rename(self.docs / "chegou")
        new = self.docs / "nova" / "funda"
        new.mkdir(parents=True)
        time.sleep(0.3)
        for n in range(3):
            (new / f"x{n}.txt").write_text(_TEXT)
        time.sleep(0.3)
        for n in range(3):
            (self.docs / "chegou" / f"n{n}.txt").write_bytes(_noise(5000))
            (self.docs / "nova" / "funda" / f"x{n}.txt").write_bytes(_noise(5000))
        self.assertTrue(self.reported.wait(5))

    def test_can_be_stopped_and_started_again(self) -> None:
        for _round in range(3):
            self._watch()
            self.assertTrue(self.watcher.active)
            self.watcher.stop()
            self.assertFalse(self.watcher.active)


class ContainmentTests(WatcherCase):
    def test_never_touches_the_desktop_or_itself(self) -> None:
        self.assertFalse(containment._may_be_paused(os.getpid()))
        self.assertFalse(containment._may_be_paused(os.getppid()))
        sleeper = self._launch("import time; time.sleep(60)")
        self.assertTrue(containment._may_be_paused(sleeper.pid))
        with mock.patch.object(containment.os, "readlink", return_value="/usr/bin/cinnamon"):
            self.assertFalse(containment._may_be_paused(sleeper.pid))
        with mock.patch.object(containment.os, "readlink", return_value="/home/x/cinnamon"):
            self.assertTrue(containment._may_be_paused(sleeper.pid), "o nome sozinho não protege")

    def test_a_pause_that_cannot_be_recorded_is_undone(self) -> None:
        sleeper = self._launch("import time; time.sleep(60)")
        self.config.update(pause_policy="auto_pause")
        report = DamageReport([str(self.files[0])], [process_ref(sleeper.pid)], is_certain=True)
        with mock.patch.object(self.pending, "_save_all", side_effect=OSError(28, "sem espaço")):
            with self.assertRaises(OSError):
                self.service.handle_damage(report)
        time.sleep(0.1)
        self.assertNotEqual(process_state(sleeper.pid), "T")

    def test_only_a_certain_author_is_paused_without_asking(self) -> None:
        sleeper = self._launch("import time; time.sleep(60)")
        self.config.update(pause_policy="auto_pause")
        item = self.service.handle_damage(DamageReport([str(self.files[0])], [process_ref(sleeper.pid)]))
        self.assertEqual(item.kind, "damaged_documents")
        self.assertNotEqual(process_state(sleeper.pid), "T")
        self.service.allow(item)
        again = DamageReport([str(self.files[0])], [process_ref(sleeper.pid)], is_certain=True)
        self.assertIsNone(self.service.handle_damage(again), "o usuário já reconheceu este programa")
        other = self._launch("import time; time.sleep(60)")
        report = DamageReport([str(self.files[0])], [process_ref(other.pid)], is_certain=True)
        self.assertIsNotNone(self.service.handle_damage(report), "outro programa na mesma pasta volta a avisar")

    def test_damage_seen_right_after_the_pause_joins_its_alert(self) -> None:
        sleeper = self._launch("import time; time.sleep(60)")
        self.config.update(pause_policy="auto_pause")
        paths = list(map(str, self.files))
        item = self.service.handle_damage(DamageReport(paths[:5], [process_ref(sleeper.pid)], is_certain=True))
        self.service.handle_damage(DamageReport(paths[5:12]))
        opened = self.pending.list_open()
        self.assertEqual([(i.pending_id, i.metadata["total"]) for i in opened], [(item.pending_id, 12)])

    def test_a_new_attack_is_announced_even_with_an_old_alert_open(self) -> None:
        paths = list(map(str, self.files))
        item = self.service.handle_damage(DamageReport(paths[:5]))
        self.pending.update(item.pending_id, lambda i: i.metadata.update(notified=True))
        again = self.service.handle_damage(DamageReport(paths[5:10]))
        self.assertTrue(again.metadata.get("notified"), "ainda é o mesmo ataque")
        with mock.patch.object(containment, "_EPISODE_SECONDS", -1.0):
            again = self.service.handle_damage(DamageReport(paths[10:15]))
        self.assertEqual((again.pending_id, again.metadata.get("notified")), (item.pending_id, None))

    def test_a_reused_process_number_is_left_alone(self) -> None:
        sleeper = self._launch("import time; time.sleep(60)")
        ref = process_ref(sleeper.pid)
        other = type(ref)(ref.pid, ref.started - 1)
        self.config.update(pause_policy="auto_pause")
        item = self.service.handle_damage(DamageReport([str(self.files[0])], [other], is_certain=True))
        self.assertEqual(item.kind, "damaged_documents")
        with self.assertRaises(ContainmentError):
            self.service.pause(item)
        self.service.terminate(item)
        self.assertIsNone(sleeper.poll())


if __name__ == "__main__":
    unittest.main()
