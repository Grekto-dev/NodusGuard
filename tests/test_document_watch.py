"""Vigia de documentos e pausa, com processos e arquivos reais.

Os "ataques" são pequenos roteiros que só gravam bytes aleatórios nos arquivos que o próprio teste criou.
"""

from __future__ import annotations

import contextlib
import math
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from mintsec import document_watch, scrambled
from mintsec.config import ConfigStore
from mintsec.document_watch import DamageReport, DocumentWatcher, process_ref, process_state
from mintsec.history import HistoryStore
from mintsec.pending import PendingStore
from mintsec.scrambled import became_scrambled, is_scrambled, lost_its_format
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
    with open(path, "rb") as source, open(new + ".w", "wb", buffering=0) as handle:
        source.read(); handle.write(os.urandom(6000)); time.sleep(0.03); handle.write(os.urandom(6000))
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

# Os dois abaixo repetem o que a campanha de 26/12/2026 mostrou: cada arquivo fica aberto para gravação por um
# instante, curto demais para ser flagrado
_READS_THEN_REPLACES = """
import os, sys, time
for path in sys.argv[1:]:
    with open(path, "rb") as source:
        size = len(source.read()); time.sleep(0.02)
    with open(path + ".qzx", "wb") as handle:
        handle.write(b"\\x01" + os.urandom(size + 15))
    os.unlink(path)
time.sleep(60)
"""
_SPACED_OUT = """
import os, sys, time
for path in sys.argv[1:]:
    time.sleep(0.4)
    with open(path, "r+b") as handle:
        size = len(handle.read()); handle.seek(0); handle.write(b"\\x01" + os.urandom(size + 15))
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

    def test_packages_and_fonts_are_not_scrambled(self) -> None:
        """Baixar vários depois de limpar a pasta parecia um ataque."""
        starts = (b"!<arch>\ndebian-binary   ", b"wOFF\0\x01", b"wOF2\0\x01", b"\0\0\0\x0cjP  \r\n", b"\x5d\0\0\x80\0")
        starts += (b"\0GITCRYPT\0", b"LZIP\1", b"\x1f\x9d\x90", b"\x89LZO\0\r\n")
        for start in starts:
            self.assertFalse(is_scrambled((start + _noise(4096))[:4096]), start)

    def test_the_next_volumes_of_a_split_file_are_not_scrambled(self) -> None:
        """Só o primeiro volume traz a marca do formato; o último do zip dividido é o próprio .zip."""
        for first, others in (
            ("a.7z.001", ("a.7z.002", "a.7z.010")),
            ("b.7z.001.tmp", ("b.7z.002",)),
            ("c.z01", ("c.z02", "c.zip")),
            ("d.tgz.aa", ("d.tgz.ab",)),
            ("e.tar.gz.00", ("e.tar.gz.01",)),
            ("f.tgz.aaa", ("f.tgz.aab",)),
            ("g-parte-aa", ("g-parte-ab",)),
            ("h.tgz.0000", ("h.tgz.0001",)),
            ("xaa", ("xab", "xba")),
            ("i.7z.001", ("i.7z.1000",)),
            ("j.tgz.00", ("j.tgz.9000",)),
            ("copia-2026122700", ("copia-2026122701", "copia-2026122789")),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                for name in others:
                    Path(tmp, name).write_bytes(_noise(5000))
                    self.assertTrue(became_scrambled(f"{tmp}/{name}"), "sem o primeiro volume, não dá para saber")
                Path(tmp, first).write_bytes(_noise(5000))
                self.assertTrue(became_scrambled(f"{tmp}/{others[0]}"), "o primeiro também é ilegível")
                for start in (b"\x1f\x8b\x08", b"foto.jpg".ljust(257, b"\0") + b"ustar"):
                    Path(tmp, first).write_bytes(start + _noise(5000))
                    for name in others:
                        self.assertFalse(became_scrambled(f"{tmp}/{name}"), name)

    def test_each_file_is_measured_only_once(self) -> None:
        """Num ataque rápido, a conta da entropia decide se a vigia acompanha quem está gravando."""
        with tempfile.TemporaryDirectory() as tmp:
            document, other = Path(tmp, "a.odt"), Path(tmp, "a.bin")
            for path in (document, other):
                path.write_bytes(_noise(5000))
            with mock.patch.object(scrambled, "is_scrambled", wraps=is_scrambled) as measure:
                self.assertTrue(became_scrambled(str(document)))
                self.assertTrue(became_scrambled(str(other)))
            self.assertEqual(measure.call_count, 2)

    def test_the_shortcut_is_stricter_than_the_measure(self) -> None:
        noise = os.urandom(4096)
        self.assertTrue(scrambled._is_incompressible(noise))
        for values in (64, 128, 200):  # cada vez mais perto do limite
            sample = bytes(byte % values for byte in noise)
            self.assertFalse(scrambled._is_incompressible(sample) or is_scrambled(sample), values)

    def test_common_text_needs_no_measuring(self) -> None:
        texts = (_TEXT.encode()[:4096], _TEXT.encode()[:4095], ("文書の要約。" * 300).encode()[:4096], b"{\"a\": 1}" * 30)
        with mock.patch.object(scrambled, "Counter", side_effect=AssertionError("não precisava medir")):
            for text in texts:
                self.assertFalse(is_scrambled(text), text[:20])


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
        self._protect_other_programs()

    def _protect_other_programs(self) -> None:
        """Um engano da vigia reprova o teste, em vez de pausar um programa de verdade de quem o está rodando."""
        own: set[document_watch.ProcessRef] = set()  # continuam sendo do teste depois que o pai termina
        strangers: list[int] = []
        send = containment._send

        def _send_to_own(ref: document_watch.ProcessRef, number: signal.Signals) -> bool:
            pid = ref.pid
            while pid not in (0, os.getpid()):
                pid = document_watch.parent_pid(pid)
            if pid:
                own.add(ref)
            if ref in own:
                return send(ref, number)
            strangers.append(ref.pid)
            return False

        patcher = mock.patch.object(containment, "_send", _send_to_own)
        patcher.start()
        self.addCleanup(lambda: self.assertEqual(strangers, [], "a vigia apontou um programa que não é do teste"))
        self.addCleanup(patcher.stop)

    def _watch(self, **options: Any) -> None:
        for _attempt in range(100):
            self.watcher.start([str(self.docs)], **options)
            self.assertTrue(self.watcher.ready.wait(5))
            if self.watcher._watch._handle >= 0:
                return
            self.watcher.stop()  # outros programas do usuário podem estar usando todas as instâncias do inotify
            time.sleep(0.2)
        self.fail("não há instâncias do inotify livres para testar a vigia")

    def _vary_sizes(self, paths: list[Path]) -> dict[Path, bytes]:
        """Tamanhos sorteados: com os mesmos, outra execução destes testes gravaria ao mesmo tempo o que esta grava."""
        for path, size in zip(paths, random.sample(range(1500, 12_000), len(paths)), strict=True):
            path.write_text(_TEXT[:size])
        return {path: path.read_bytes() for path in paths}

    def _idle_watch(self) -> document_watch._Watch:
        """Uma vigia parada, para conferir uma decisão dela por vez."""
        watch = document_watch._Watch([], self.reports.append, ignored="")
        self.addCleanup(lambda: (os.close(watch._wake_read), os.close(watch._wake_write)))
        return watch

    def _launch(self, script: str, *args: str, **options: Any) -> subprocess.Popen:
        path = self.root / "roteiro.py"
        path.write_text(textwrap.dedent(script))
        process = subprocess.Popen([sys.executable, str(path), *args], **options)

        def _end() -> None:
            process.kill()
            process.wait()

        self.addCleanup(_end)
        return process

    def _launch_shell(self, script: str, *args: str, **options: Any) -> subprocess.Popen:
        shell = subprocess.Popen(["bash", "-c", script, "bash", *args], start_new_session=True, **options)
        self.addCleanup(self._end_group, shell)
        return shell

    @staticmethod
    def _end_group(leader: subprocess.Popen) -> None:
        """Os programas que ele iniciou são pausados junto. Sem isto, ficariam parados depois do teste."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(leader.pid, signal.SIGKILL)
        leader.wait()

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
        reading = 'open(path, "rb", buffering=0) as source: data = source.read()\n    with open('
        script = _TO_ANOTHER_FOLDER.replace("time.sleep(60)", "import shutil; shutil.rmtree(out); time.sleep(60)")
        script = script.replace('open(path, "rb") as source, open(', reading).replace("len(source.read())", "len(data)")
        self._launch(script, str(out), *map(str, self.files[:20]))
        self.assertTrue(self.reported.wait(5), "os documentos se perderam do mesmo jeito")

    def test_documents_that_come_back_or_leave_with_their_folder_are_not_lost(self) -> None:
        """Refazer um site apaga as páginas, copia as fontes e regrava tudo; o ``rm -rf`` apaga tudo, aos poucos."""
        author = [process_ref(self._launch("import time; time.sleep(60)").pid)]
        for name, is_author_known in (("refeita", False), ("refeita, com autor provável", True), ("apagada", False)):
            with self.subTest(name), mock.patch.object(
                document_watch._WriterSampler, "authors", return_value=(author if is_author_known else [], False)
            ):
                folder = self.docs / "site"
                folder.mkdir()
                pages = [folder / f"p{number}.html" for number in range(8)]
                fonts = [folder / f"f{number}.woff2" for number in range(8)]
                for path in pages:
                    path.write_text(_TEXT)
                self._watch()
                for path in fonts:
                    path.write_bytes(_noise(5000))
                for path in pages:
                    path.unlink()
                self._wait_for_enough_damage()
                for path in pages if name != "apagada" else ():
                    path.write_text(_TEXT)
                if name == "apagada":
                    shutil.rmtree(folder)
                self.assertFalse(self.reported.wait(2.5))
                self.watcher.stop()
                shutil.rmtree(folder, ignore_errors=True)

    def _wait_for_enough_damage(self) -> None:
        deadline = time.monotonic() + 5
        while self.watcher._watch._enough_since is None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNotNone(self.watcher._watch._enough_since)

    def test_the_backup_destination_is_not_watched(self) -> None:
        repo = self.docs / "copias"
        (repo / "data").mkdir(parents=True)
        self._watch(ignored=str(repo))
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

    def test_pauses_who_reads_each_file_whole_before_replacing_it(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        attack = self._launch(_READS_THEN_REPLACES, *map(str, self.files))
        self.assertTrue(self.reported.wait(10))
        self.assertEqual(process_state(attack.pid), "T")
        self.assertGreater(self._intact(), 20)

    def test_pauses_who_damages_one_file_at_a_time(self) -> None:
        self.config.update(pause_policy="auto_pause")
        cases = (
            ("logo de início", False),
            ("depois de outro arquivo suspeito", True),
        )
        for name, was_already_looking in cases:
            with self.subTest(name):
                originals = self._vary_sizes(self.files[:12])
                self.reported.clear()
                self._watch()
                if was_already_looking:
                    self.files[-1].write_bytes(_noise(5000))
                    time.sleep(0.3)
                attack = self._launch(_SPACED_OUT, *map(str, originals))
                self.assertTrue(self.reported.wait(20))
                self.assertEqual(process_state(attack.pid), "T")
                lost = sum(not path.exists() or path.read_bytes() != data for path, data in originals.items())
                self.assertLessEqual(lost, 7)
                self.watcher.stop()
                attack.kill()

    @unittest.skipUnless(shutil.which("openssl"), "sem openssl")
    def test_pauses_the_script_that_starts_a_program_for_each_file(self) -> None:
        self.config.update(pause_policy="auto_pause")
        encrypt = "openssl enc -aes-256-cbc -pbkdf2 -k x"
        cases = {
            "um programa por arquivo": f'{encrypt} -in "$f" -out "$f.enc"',
            "um lê, num instante, e outro grava": f'cat "$f" | {encrypt} -out "$f.enc"',
        }
        for name, command in cases.items():
            with self.subTest(name):
                for path in self.files:
                    path.write_text(_TEXT)
                self.reported.clear()
                self._watch()
                script = f'for f; do {command} && rm "$f"; done; sleep 60'
                shell = self._launch_shell(script, *map(str, self.files))
                self.assertTrue(self.reported.wait(10))
                self.assertEqual(process_state(shell.pid), "T")
                self.assertGreater(self._intact(), 10)
                self.watcher.stop()
                self._end_group(shell)
                for path in self.docs.rglob("*.enc"):
                    path.unlink()

    def test_there_is_no_certainty_without_a_program(self) -> None:
        self._watch()
        for path in self.files[:10]:  # quem grava é este processo, que a vigia não olha
            path.write_bytes(_noise(5000))
        self.assertTrue(self.reported.wait(6))
        self.assertEqual((self.reports[0].processes, self.reports[0].is_certain), ([], False))

    def test_a_program_that_only_shows_the_documents_is_not_paused(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        code = """
            import sys, time
            held = [open(path, "rb") for path in sys.argv[1:]]
            for handle in held:
                handle.read(100)
            screen = open("/dev/null", "wb", buffering=0)
            while True:
                screen.write(b"x" * 4000); time.sleep(0.002)
        """
        viewer = subprocess.Popen([sys.executable, "-c", textwrap.dedent(code), *map(str, self.files[:20])])
        self.addCleanup(lambda: (viewer.kill(), viewer.wait()))
        time.sleep(0.5)
        attack = self._launch(_READS_THEN_REPLACES, *map(str, self.files))
        self.assertTrue(self.reported.wait(10))
        self.assertEqual((process_state(attack.pid), process_state(viewer.pid) != "T"), ("T", True))

    def test_moving_documents_away_while_opaque_files_arrive_is_not_paused(self) -> None:
        self.config.update(pause_policy="auto_pause")
        away = self.root / "disco"
        away.mkdir()
        self._watch()
        mover = self._launch(
            """
            import os, sys, time
            for path in sys.argv[2:]:
                with open(path, "rb") as source:
                    data = source.read(); time.sleep(0.02)
                with open(os.path.join(sys.argv[1], os.path.basename(path)), "wb") as copy:
                    copy.write(data)
                os.unlink(path)
            time.sleep(60)
            """,
            str(away),
            *map(str, self.files),
        )
        for index in range(40):
            (self.docs / ("sub" if index % 2 else "") / f"baixado{index}.bin").write_bytes(_noise(5000))
            time.sleep(0.03)
        self.reported.wait(4)
        self.assertNotEqual(process_state(mover.pid), "T")

    def test_the_search_is_short_and_starts_quickly(self) -> None:
        """Um documento suspeito é o gatilho mais comum: não pode ocupar o processador por segundos."""
        sampler = document_watch._WriterSampler()
        with mock.patch.object(sampler, "_note_open_files") as inspect:
            sampler.sample()
        self.assertFalse(inspect.called, "a primeira olhada não examina os arquivos de todos os programas")

        looks = []
        real = document_watch._WriterSampler.sample

        def _count(*args: Any, **options: Any) -> Any:
            looks.append(time.monotonic())
            return real(*args, **options)

        with mock.patch.object(document_watch._WriterSampler, "sample", _count):
            self._watch()
            self.files[0].write_bytes(_noise(5000))
            time.sleep(3.5)
        self.assertGreater(len(looks), 3)
        self.assertLess(len(looks), 25)

    def test_the_amount_written_points_to_one_program_or_to_none(self) -> None:
        one, other = document_watch.ProcessRef(1, 1), document_watch.ProcessRef(2, 1)
        lost = {(1, number) for number in range(3)}
        sampler = document_watch._WriterSampler()
        sampler._writes.update({one.pid: 3, other.pid: 3})
        with mock.patch.object(document_watch, "_acts_for_others", lambda pid: pid == other.pid):
            sampler._matches = {one: {((1, 0),): 1000, ((1, 1),): 2000}}
            self.assertEqual(sampler.matching(lost), [], "duas vezes podem ser coincidência")
            sampler._matches[one][(1, 2),] = 2000
            self.assertEqual(sampler.matching(lost), [], "o mesmo tamanho repetido também")
            sampler._matches[one][(1, 2),] = 3000
            self.assertEqual(sampler.matching(lost), [one])
            self.assertEqual(sampler.matching({(1, 0), (1, 1)}), [], "um deles não tomou o lugar de documento nenhum")
            sampler._matches[other] = dict(sampler._matches[one])
            self.assertEqual(sampler.matching(lost), [one], "um programa de cópia só gera aviso")
            sampler._writes[one.pid] = 6
            self.assertEqual(sampler.matching(lost), [], "gravou demais fora das perdas")

    def test_two_programs_that_wrote_the_same_amounts_are_only_reported(self) -> None:
        self.config.update(pause_policy="auto_pause")
        programs = [self._launch("import time; time.sleep(60)") for _number in range(2)]
        suspects = [process_ref(program.pid) for program in programs]
        with mock.patch.object(document_watch._WriterSampler, "matching", return_value=suspects):
            self._watch()
            for path in self.files[:6]:
                path.write_bytes(_noise(5000))
            self.assertTrue(self.reported.wait(5))
        self.assertEqual((self.reports[0].processes, self.reports[0].is_certain), (suspects, False))
        self.assertNotIn("T", [process_state(program.pid) for program in programs])

    def test_only_who_reads_a_bit_less_than_it_writes_is_the_author(self) -> None:
        """O resultado é o original e um cabeçalho, ou um terço maior em base64. Quem copia lê tudo o que grava."""
        code = """
            import sys
            source, target = open("/dev/zero", "rb", 0), open("/dev/null", "wb", 0)
            for line in sys.stdin:
                size, read = map(int, line.split())
                source.read(max(0, read - len(line))); target.write(bytes(size)); print(flush=True)
        """
        programs = {}
        for name in ("autor", "autor em base64", "jogo", "cópia", "download", "recebe em blocos"):
            programs[name] = self._launch(code, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.addCleanup(programs[name].stdin.close)
            self.addCleanup(programs[name].stdout.close)

        def _write(name: str, size: int, read: int) -> None:
            programs[name].stdin.write(f"{size} {read}\n")
            programs[name].stdin.flush()
            programs[name].stdout.readline()

        for name in programs:
            _write(name, 1, 1)  # já começou
        lost: list[document_watch._Scrambled] = []
        sampler = document_watch._WriterSampler()
        sampler.sample()
        # Sorteados: outra execução deste teste, ao mesmo tempo, gravaria as mesmas quantidades. Com menos de 4800
        # bytes, ler 1200 a menos seria justamente a conta do base64
        for number, size in enumerate(random.sample(range(5000, 12_000), 4)):
            amounts = {
                "autor": size - 24,
                "autor em base64": size * 3 // 4 - 24,
                "jogo": size - 24,
                "cópia": size,
                "download": 0,
                "recebe em blocos": size - 1200,  # o resto tinha sido lido antes
            }
            for name, read in amounts.items():
                _write(name, size, read)
            time.sleep(0.01)  # o relógio dos arquivos anda de 4 em 4 ms
            lost.append(document_watch._Scrambled(time.monotonic(), (1, number), size, time.time() - 0.005))
            for _look in range(3):
                sampler.sample(lost)
                _write("jogo", 7000, 100)
        authors = {process_ref(programs[name].pid) for name in ("autor", "autor em base64")}
        self.assertEqual(set(sampler.matching({arrival.inode for arrival in lost})), authors)

    def test_the_amount_still_counts_when_the_news_of_a_file_arrives_late(self) -> None:
        """A olhada pode ver o contador já com o arquivo seguinte, cuja notícia só é lida depois."""
        author = process_ref(os.getpid())
        sampler = document_watch._WriterSampler()
        lost: list[document_watch._Scrambled] = []
        done = 0
        for number, size in enumerate((3000, 5000, 9000, 4000)):
            at = float(number)
            sampler._gains = {author.pid: ((done, done, at), (done + size - 24, done + size, at + 0.5))}
            done += size
            lost.append(document_watch._Scrambled(at, (1, number), size, at + 0.4))
            sampler._compare_amounts(lost)
        sampler._writes[author.pid] = 4
        self.assertEqual(sampler.matching({arrival.inode for arrival in lost}), [author])

    def test_only_what_takes_the_place_of_a_document_counts(self) -> None:
        """Apagar documentos e depois receber arquivos opacos é uma arrumação; um some e outro surge, uma troca."""
        watch = self._idle_watch()

        def _arrive(name: str, number: int, at: float, document: str = "") -> None:
            watch._scrambled[name] = document_watch._Scrambled(at, (1, number), 5000, 0.0, at, document)

        def _remove(*times: float) -> None:
            watch._removed = {f"/d/{number}.txt": at for number, at in enumerate(times)}

        _remove(*(number / 100 for number in range(5)))
        self.assertEqual(watch._replacements()[1], set())
        for number in range(5):
            _arrive(f"/d/p{number}.deb", number, 0.2 + number / 100)
        self.assertEqual(watch._replacements()[1], {(1, 0)}, "só o primeiro surgiu logo depois de um sumir")
        for name, removals in (
            ("um de cada vez", [number + 0.01 for number in range(5)]),
            ("vários ao mesmo tempo", [2.5, 2.6, 2.7, 4.1, 4.2]),
            ("com outros que ninguém trocou", [number + shift for number in range(5) for shift in (0.01, 0.02, 0.03)]),
        ):
            _remove(*removals)
            for number in range(5):
                _arrive(f"/d/p{number}.deb", number, float(number))
            self.assertEqual(len(watch._replacements()[1]), 5, name)
        _remove(*(60.0 + number for number in range(5)))
        self.assertEqual(watch._replacements()[1], set(), "sumiram muito depois")
        watch._removed = {f"/e/{number}.txt": number + 0.01 for number in range(5)}
        self.assertEqual(watch._replacements()[1], set(), "em outra pasta")
        _arrive("/d/r.txt", 9, 50.0)
        self.assertEqual(watch._replacements(), ({(1, 9)}, set()), "o próprio documento mudou")
        watch._scrambled.clear()
        watch._removed = {"/d/0.txt": 50.0}
        _arrive("/d/0.qzx", 7, 50.0, "/d/0.txt")
        _arrive("/d/p.deb", 8, 50.1)
        self.assertEqual(watch._replacements(), ({(1, 7)}, set()), "este documento já tem quem o substituiu")

    def test_a_file_named_after_the_document_erased_next_took_its_place(self) -> None:
        """Cada documento só pode ter sido trocado por um arquivo, que já estava pronto quando ele foi apagado."""
        watch = self._idle_watch()
        here = str(self.docs)
        lost = dict.fromkeys(("foto.jpg", "r1.txt", "a.b.txt", "c.b.txt", "par.jpg", "par.xml", "volta.js"), 70.0)
        watch._removed = {f"{here}/{name}": at for name, at in {**lost, "antes.txt": 50.0}.items()}
        (self.docs / "volta.js").write_text(_TEXT)
        same = ("foto.jpg.enc", "r1.enc", "a.b.qzx", "c.b.txt.x.y", "par.jpg.enc", "par.xml.enc")
        others = ("volta.js.br", "sub/foto.enc", "fotografia.enc", "r2.enc", "nome", "antes.txt.enc", "foto.2.enc")
        for number, name in enumerate(same + others):
            watch._scrambled[f"{here}/{name}"] = document_watch._Scrambled(60.0, (1, number), 5000, 0.0, 60.0)
        self.assertEqual(watch._replacements(), ({(1, number) for number in range(len(same))}, set()))

    def test_only_documents_replaced_by_as_much_data_count_as_read_by_the_author(self) -> None:
        watch = self._idle_watch()
        watch._sampler.sizes = dict.fromkeys(("/d/a.txt", "/d/b.txt", "/d/depois.txt", "/d/fica.txt", "/e/c.txt"), 9000)
        watch._sampler.sizes["/d/menor.txt"] = 3000
        watch._removed = {"/d/a.txt": 10.0, "/d/menor.txt": 10.0, "/d/depois.txt": 60.0, "/e/c.txt": 10.0}
        watch._scrambled = {
            "/d/1.qzx": document_watch._Scrambled(10.1, (1, 1), 9040, 0.0, 10.1),
            "/d/b.txt": document_watch._Scrambled(20.0, (1, 2), 9016, 0.0, 20.0),
        }
        self.assertEqual(watch._replaced(), {"/d/a.txt": 9000, "/d/b.txt": 9000})

    @unittest.skipUnless(os.access("/dev/fuse", os.R_OK | os.W_OK), "sem FUSE")
    def test_who_serves_a_folder_acts_for_others(self) -> None:
        server = self._launch(
            "import os, time; os.open('/dev/fuse', os.O_RDWR); print(flush=True); time.sleep(60)",
            stdout=subprocess.PIPE,
        )
        self.addCleanup(server.stdout.close)
        server.stdout.readline()
        self.assertTrue(document_watch._acts_for_others(server.pid))
        self.assertFalse(document_watch._acts_for_others(os.getpid()))

    def test_who_reads_the_documents_must_also_write_what_replaced_them(self) -> None:
        """Um antivírus e uma cópia podem ler um a um os documentos logo antes de o ataque os trocar."""
        scanner, copy, attack = (document_watch.ProcessRef(number, 1) for number in (1, 2, 3))
        replaced = {f"/d/{number}.txt": 5000 for number in range(4)}
        inodes = {(1, number) for number in range(4)}
        sampler = document_watch._WriterSampler()
        sampler._read = {path: {scanner, copy, attack} for path in replaced}
        sampler._initial = {scanner.pid: 100, copy.pid: 100, attack.pid: 100}
        sampler._totals = {scanner.pid: (90_000, 900), copy.pid: (90_000, 90_000), attack.pid: (90_000, 20_164)}
        self.assertEqual(sampler.readers_of(replaced, inodes), [])
        sampler.writers = {(1, 0): {attack, scanner}, (9, 9): {copy}}
        self.assertEqual(sampler.readers_of(replaced, inodes), [attack], "visto com um dos arquivos novos")
        self.assertEqual(sampler.readers_of(dict(list(replaced.items())[:2]), inodes), [], "dois são coincidência")
        sampler.writers = {}
        sampler._matches = {attack: {((1, 1), (1, 2)): 10_032}, copy: {((9, 9),): 5000}}
        self.assertEqual(sampler.readers_of(replaced, inodes), [attack], "gravou o tamanho de dois deles")

    def test_who_reads_a_document_after_the_damage_is_only_reacting(self) -> None:
        """Um indexador ou um cliente de sincronia abre cada arquivo logo que ele muda."""
        damaged, whole = self.files[:2]
        damaged.write_bytes(_noise(5000))
        sampler = document_watch._WriterSampler()
        sampler.since = damaged.stat().st_ctime
        sampler._note_open_files(os.getpid())
        with open(damaged, "rb"), open(whole, "rb"):
            sampler._note_open_files(os.getpid())
        self.assertEqual(list(sampler._read), [str(whole)])

    def test_who_closes_a_file_just_after_it_changed_was_writing_it(self) -> None:
        """Num ataque com várias linhas de execução, os arquivos já estão abertos quando a procura começa."""
        author = process_ref(os.getpid())
        handles = [open(path, "r+b") for path in self.files[:4]]
        inodes = [(info.st_dev, info.st_ino) for info in (os.fstat(handle.fileno()) for handle in handles)]

        def _damaged(numbers: tuple[int, ...], delay: float = 0.0) -> list[document_watch._Scrambled]:
            at = time.monotonic() + delay
            return [document_watch._Scrambled(at, inodes[number], 5000, 0.0, at) for number in numbers]

        sampler = document_watch._WriterSampler()
        sampler._writes[os.getpid()] = 1
        for handle in handles[:3]:
            handle.read(100)
        sampler._note_open_files(os.getpid())
        self.assertFalse(sampler.authors(_damaged((0, 1)))[1], "só tê-los abertos não prova nada")
        for number in (0, 1, 3):
            handles[number].close()
        sampler._note_open_files(os.getpid())
        handles[2].close()
        self.assertFalse(sampler.authors(_damaged((1, 2)))[1], "um arquivo só pode ser coincidência")
        self.assertFalse(sampler.authors(_damaged((1, 3)))[1], "na posição zero, só o mantinha aberto")
        self.assertFalse(sampler.authors(_damaged((0, 1), delay=1.0))[1], "mudaram bem depois de ele os fechar")
        self.assertEqual(sampler.authors(_damaged((0, 1))), ([author], True))

    def test_who_saved_the_documents_before_the_damage_is_not_the_author(self) -> None:
        """Um programa que salva os documentos de vez em quando os abre de novo depois de outro os estragar."""
        inodes = [(info.st_dev, info.st_ino) for info in map(os.stat, self.files[:2])]
        sampler = document_watch._WriterSampler()
        sampler._writes[os.getpid()] = 1

        def _save() -> None:
            handles = [open(path, "r+b", buffering=0) for path in self.files[:2]]
            for handle in handles:
                handle.write(b"uma frase nova")
            sampler._note_open_files(os.getpid())
            for handle in handles:
                handle.close()
            sampler._note_open_files(os.getpid())

        sampler._note_open_files(os.getpid())
        _save()
        time.sleep(document_watch._MAX_NEWS_DELAY + 0.1)
        at = time.monotonic()
        damaged = [document_watch._Scrambled(at, inode, 5000, 0.0, at) for inode in inodes]
        self.assertFalse(sampler.authors(damaged)[1])
        time.sleep(0.05)
        _save()
        self.assertFalse(sampler.authors(damaged)[1])

    def test_an_open_document_is_evidence_only_for_a_while(self) -> None:
        """Um editor abre os documentos e fica neles, na posição zero. Quem grava logo avança, ou os fecha."""
        inodes = [(info.st_dev, info.st_ino) for info in map(os.stat, self.files[:2])]

        def _is_author(delay: float) -> bool:
            at = time.monotonic() + delay
            return sampler.authors([document_watch._Scrambled(at, inode, 5000, 0.0, at) for inode in inodes])[1]

        sampler = document_watch._WriterSampler()
        sampler._note_open_files(os.getpid())
        handles = [open(path, "r+b", buffering=0) for path in self.files[:2]]
        self.addCleanup(lambda: [handle.close() for handle in handles])
        sampler._note_open_files(os.getpid())
        self.assertFalse(_is_author(1.0), "não gravou nada, em lugar nenhum")
        sampler._writes[os.getpid()] = 1
        self.assertTrue(_is_author(1.0))
        self.assertFalse(_is_author(document_watch._HOT_SECONDS + 1))
        for handle in handles:
            handle.write(b"uma frase nova")
        sampler._note_open_files(os.getpid())
        self.assertTrue(_is_author(document_watch._HOT_SECONDS + 1))

    def test_looks_closely_at_who_is_writing_and_at_the_programs_it_starts(self) -> None:
        """Cada arquivo fica aberto por um instante, e um processo por arquivo dura poucos milissegundos."""
        writer = self._launch(
            """
            import time
            screen = open("/dev/null", "wb", buffering=0)
            while True:
                screen.write(b"x" * 5000); time.sleep(0.001)
            """
        )
        time.sleep(0.3)
        sampler = document_watch._WriterSampler()
        sampler.sample()
        time.sleep(0.05)
        seen: list[int] = []
        with (
            mock.patch.object(sampler, "_note_open_files", side_effect=lambda pid, *_args: seen.append(pid) or 1),
            mock.patch.object(document_watch, "_children", lambda pid: [os.getpid()] if pid == writer.pid else []),
        ):
            sampler.sample()
        self.assertGreater(seen.count(writer.pid), 2)
        self.assertIn(os.getpid(), seen, "este processo só aparece como filho de quem está gravando")

    def test_a_first_look_that_fails_does_not_make_every_program_look_new(self) -> None:
        """Quem parece ter acabado de começar é suspeito de ter aberto há pouco tudo o que tem aberto."""
        holder = self._launch(
            """
            import sys, time
            held = [open(path, "r+b", buffering=0) for path in sys.argv[1:]]
            screen = open("/dev/null", "wb", buffering=0)
            [handle.read(100) for handle in held]
            print(flush=True)
            while True:
                screen.write(b"x" * 3000); time.sleep(0.002)
            """,
            *map(str, self.files[:3]),
            stdout=subprocess.PIPE,
        )
        self.addCleanup(holder.stdout.close)
        holder.stdout.readline()
        inodes = [(info.st_dev, info.st_ino) for info in map(os.stat, self.files[:3])]
        real = document_watch._read_status

        def _fail(path: str) -> bytes:
            if path.startswith(f"/proc/{holder.pid}/"):
                raise OSError(24, "sem descritores livres")
            return real(path)

        failures = {
            "nenhum programa listado": mock.patch.object(document_watch.os, "listdir", side_effect=OSError(24, "")),
            "nenhum programa lido": mock.patch.object(document_watch, "_read_status", side_effect=OSError(24, "")),
            "só este não foi lido": mock.patch.object(document_watch, "_read_status", side_effect=_fail),
        }
        for name, failure in failures.items():
            with self.subTest(name):
                sampler = document_watch._WriterSampler()
                with failure, contextlib.suppress(OSError):
                    sampler.sample()
                for _look in range(3):
                    time.sleep(0.02)
                    sampler.sample()
                at = time.monotonic()
                damaged = [document_watch._Scrambled(at, inode, 5000, 0.0, at) for inode in inodes]
                self.assertFalse(sampler.authors(damaged)[1])

    def test_small_documents_are_protected_too(self) -> None:
        self.config.update(pause_policy="auto_pause")
        for size in (400, 900):
            with self.subTest(size):
                for path in self.files:
                    path.write_text(_TEXT[:size])
                self.reported.clear()
                self._watch()
                attack = self._launch(_IN_PLACE, *map(str, self.files))
                self.assertTrue(self.reported.wait(10))
                self.assertEqual(process_state(attack.pid), "T")
                self.watcher.stop()
                attack.kill()

    def test_programs_that_only_have_to_do_with_the_documents_are_not_paused(self) -> None:
        """Quem estraga os documentos é este processo, que a vigia não olha: qualquer programa apontado é engano."""
        self.config.update(pause_policy="auto_pause")
        cases = {
            "copia o que muda, na hora": """
                for number, line in enumerate(sys.stdin):
                    with open(line.strip(), "rb") as source, open(f"{root}/copia{number}", "wb") as copy:
                        copy.write(source.read())
            """,
            "copia os documentos antes de eles mudarem": """
                sys.stdin.readline()
                target = f"{os.path.dirname(docs[0])}/cofre"; os.mkdir(target); time.sleep(0.05)
                for number, path in enumerate(docs[1:]):
                    with open(path, "rb") as source, open(f"{target}/{number}.x", "wb", buffering=0) as copy:
                        size = len(source.read()); copy.write(b"\\1" + os.urandom(size // 2)); time.sleep(0.1)
                        copy.write(os.urandom(size // 2))
                sys.stdin.read()
            """,
            "acrescenta a registros": """
                held = [open(path, "ab", buffering=0) for path in docs]
                while True:
                    [handle.write(b"tudo certo por aqui\\n" * 60) for handle in held]; time.sleep(0.05)
            """,
            "abre um registro, acrescenta e fecha": """
                while True:
                    for path in docs:
                        with open(path, "ab", buffering=0) as handle:
                            handle.write(b"tudo certo por aqui\\n" * 60); time.sleep(0.004)
            """,
            "inicia outros programas, que herdam os documentos abertos": """
                held = [os.open(path, os.O_RDWR) for path in docs]
                [os.read(handle, 100) for handle in held]
                [os.set_inheritable(handle, True) for handle in held]
                while True:
                    subprocess.run(["sleep", "0.1"], close_fds=False)
            """,
        }
        for name, code in cases.items():
            with self.subTest(name):
                files = [self.docs / f"{number}.log" for number in range(8)]
                for number, path in enumerate(files):
                    path.write_text(_TEXT[: 3000 + 900 * number])
                self.reported.clear()
                self.reports.clear()
                self._watch()
                start = "import os, subprocess, sys, time\nroot, *docs = sys.argv[1:]\n"
                bystander = self._launch(
                    start + textwrap.dedent(code), str(self.root), *map(str, files), stdin=subprocess.PIPE, text=True
                )
                self.addCleanup(bystander.stdin.close)
                time.sleep(0.4)
                for path in files:
                    if self.reported.is_set():
                        break
                    with open(path, "r+b") as handle:
                        handle.write(_noise(path.stat().st_size + 15))
                    if name.startswith("copia"):
                        bystander.stdin.write(f"{path}\n")
                        bystander.stdin.flush()
                    time.sleep(0.3)
                self.assertTrue(self.reported.wait(5))
                self.assertEqual((self.reports[0].is_certain, process_state(bystander.pid) == "T"), (False, False))
                self.watcher.stop()
                bystander.kill()

    def test_an_editor_that_closes_its_documents_is_not_the_author(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._vary_sizes(self.files[:12])
        self._watch()
        code = """
            import sys, time
            held = [open(path, "r+b", buffering=0) for path in sys.argv[1:]]
            screen, start = open("/dev/null", "wb", buffering=0), time.monotonic()
            while True:
                screen.write(b"x" * 4000); time.sleep(0.002)
                if held and time.monotonic() - start > 1.5:
                    held.pop().close()
        """
        editor = subprocess.Popen([sys.executable, "-c", textwrap.dedent(code), *map(str, self.files[1:4])])
        self.addCleanup(lambda: (editor.kill(), editor.wait()))
        time.sleep(0.3)
        attack = self._launch(_SPACED_OUT, *map(str, self.files[:12]))
        self.assertTrue(self.reported.wait(15))
        self.assertEqual((process_state(attack.pid), process_state(editor.pid) != "T"), ("T", True))

    def test_files_that_arrive_after_a_cleanup_do_not_pause_who_copies_them(self) -> None:
        self.config.update(pause_policy="auto_pause")
        outside = self.root / "fora"
        outside.mkdir()
        packages = [outside / f"{number}.deb" for number in range(8)]
        for number, path in enumerate(packages):
            path.write_bytes(_noise(20_000 + 3000 * number))
        slowly = """
            import os, sys, time
            for path in sys.argv[1:]:
                data = open(path, "rb").read()
                with open(os.path.basename(path), "wb", buffering=0) as copy:
                    copy.write(data[:9000]); time.sleep(0.03); copy.write(data[9000:])
            time.sleep(60)
        """
        for name, copying in (
            ("um cp por arquivo", 'for f; do cp "$f" .; sleep 0.25; done; sleep 60'),
            ("um programa, devagar", f'exec "{sys.executable}" -c "$SLOWLY" "$@"'),
        ):
            with self.subTest(name):
                for path in self.files:
                    path.write_text(_TEXT)
                self.reported.clear()
                self._watch()
                script = f'cd "$1"; shift; rm ./*.txt; {copying}'
                environment = {**os.environ, "SLOWLY": textwrap.dedent(slowly)}
                shell = self._launch_shell(script, str(self.docs), *map(str, packages), env=environment)
                self.assertTrue(self.reported.wait(10), "o aviso continua")
                self.assertNotEqual(process_state(shell.pid), "T")
                self.watcher.stop()
                self._end_group(shell)
                for path in packages:
                    (self.docs / path.name).unlink(missing_ok=True)

    def test_who_updates_a_tree_of_folders_is_not_paused(self) -> None:
        """Em cada pasta saem alguns documentos e entram arquivos opacos, sempre um logo depois do outro."""
        self.config.update(pause_policy="auto_pause")
        for number in range(5):
            (self.docs / f"p{number}").mkdir()
            for index in range(5):
                (self.docs / f"p{number}/{index}.txt").write_text(_TEXT)
        self._watch()
        updater = self._launch(
            """
            import os, sys, time
            for folder in sorted(entry.path for entry in os.scandir(sys.argv[1]) if entry.is_dir()):
                for name in os.listdir(folder):
                    os.unlink(f"{folder}/{name}")
                for index in range(2):
                    with open(f"{folder}/{index}.bin", "wb", buffering=0) as handle:
                        handle.write(b"\\x01" + os.urandom(9000)); time.sleep(0.03); handle.write(os.urandom(9000))
            time.sleep(60)
            """,
            str(self.docs),
        )
        self.assertTrue(self.reported.wait(8), "o aviso continua")
        self.assertNotEqual(process_state(updater.pid), "T")

    def test_who_downloads_to_the_folder_being_damaged_is_not_the_author(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        browser = self._launch(
            """
            import os, sys, time
            for index in range(1000):
                with open(f"{sys.argv[1]}/{index}.bin", "wb", buffering=0) as handle:
                    handle.write(b"\\x01" + os.urandom(9000)); time.sleep(0.02); handle.write(os.urandom(9000))
            """,
            str(self.docs),
        )
        time.sleep(0.5)
        for path in self.files[:20]:  # quem estraga é este processo, que a vigia não olha
            path.write_bytes(_noise(5000))
            time.sleep(0.02)
        self.assertTrue(self.reported.wait(6))
        self.assertNotEqual(process_state(browser.pid), "T")

    def test_who_downloads_opaque_files_elsewhere_is_not_paused(self) -> None:
        self.config.update(pause_policy="auto_pause")
        downloads = self.root / "docs" / "baixados"
        downloads.mkdir()
        self._watch()
        browser = self._launch(
            """
            import os, sys, time
            for index in range(1000):
                with open(f"{sys.argv[1]}/{index}.bin", "wb", buffering=0) as handle:
                    handle.write(b"\\x01" + os.urandom(9000)); time.sleep(0.02); handle.write(os.urandom(9000))
            """,
            str(downloads),
        )
        time.sleep(0.5)
        for path in self.files[:20]:  # quem estraga é este processo, que a vigia não olha
            path.write_bytes(_noise(5000))
            time.sleep(0.02)
        self.assertTrue(self.reported.wait(6))
        self.assertNotEqual(process_state(browser.pid), "T")

    def test_a_program_that_only_keeps_documents_open_is_not_paused(self) -> None:
        self.config.update(pause_policy="auto_pause")
        self._watch()
        code = """
            import sys, time
            held = [open(path, "r+b", buffering=0) for path in sys.argv[1:]]
            for handle in held:
                handle.read(100)
            other = open("/dev/null", "wb", buffering=0)
            while True:
                other.write(b"x" * 4000); time.sleep(0.002)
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

    def test_opaque_files_alone_are_not_even_counted(self) -> None:
        """Extrair milhares de arquivos opacos não pode ocupar o processador."""
        with mock.patch.object(document_watch._Watch, "_damage", side_effect=AssertionError("não precisava")) as count:
            self._watch()
            for index in range(300):
                (self.docs / f"dado{index}.bin").write_bytes(_noise(2000))
            time.sleep(0.5)
            self.assertEqual((count.called, len(self.watcher._watch._scrambled)), (False, 300))

    def test_what_is_old_is_forgotten(self) -> None:
        with mock.patch.object(document_watch, "_WINDOW_SECONDS", 0.5):
            self._watch()
            for index in range(200):
                path = self.docs / f"nota{index}.txt"
                path.write_text(_TEXT)
                path.rename(self.docs / f"final{index}.txt").unlink()
                (self.docs / f"{index}.lock").touch()
                (self.docs / f"{index}.lock").rename(self.root / f"{index}.txt")
            time.sleep(0.7)
            (self.docs / "fim.txt").write_text(_TEXT)
            time.sleep(0.3)
            watch = self.watcher._watch
            kept = (watch._scrambled, watch._created, watch._removed, watch._moving, watch._old_names)
            self.assertLessEqual(sum(map(len, kept)), 1)

    def test_every_case_starts_the_search_again(self) -> None:
        """A primeira perda de um caso novo não pode ser confundida com as do anterior, já vencido."""
        looks: list[document_watch._WriterSampler] = []
        real = document_watch._WriterSampler.sample

        def _count(sampler: document_watch._WriterSampler, *args: Any) -> None:
            looks.append(sampler)
            if len(looks) == 1:
                raise OSError(24, "sem descritores livres")  # não pode encerrar a vigia
            real(sampler, *args)

        with (
            mock.patch.object(document_watch, "_WINDOW_SECONDS", 1.0),
            mock.patch.object(document_watch, "_HOT_SECONDS", 0.3),
            mock.patch.object(document_watch._WriterSampler, "sample", _count),
        ):
            self._watch()
            samplers = []
            for _case in range(2):
                looks_before = len(looks)
                self.files[0].write_bytes(_noise(5000))
                time.sleep(1.5)
                self.assertGreater(len(looks), looks_before + 1)
                samplers.append(looks[-1])
            self.assertIsNot(samplers[0], samplers[1], "os contadores são de outro caso")

    def test_the_same_file_written_again_is_not_a_new_loss(self) -> None:
        """Um programa pode apagar e regravar o mesmo arquivo cifrado o dia todo: só a primeira vez merece procura."""
        looks = []
        real = document_watch._WriterSampler.sample
        with (
            mock.patch.object(document_watch, "_HOT_SECONDS", 0.2),
            mock.patch.object(
                document_watch._WriterSampler, "sample", lambda *args: (looks.append(time.monotonic()), real(*args))
            ),
        ):
            self._watch()
            counts = []
            for _time in range(3):
                self.files[0].unlink()
                self.files[0].write_bytes(_noise(5000))
                time.sleep(0.6)
                counts.append(len(looks))
        self.assertGreater(counts[0], 0)
        self.assertEqual(counts[0], counts[2])

    def test_the_work_is_limited_to_a_part_of_one_core(self) -> None:
        def _burn(*_args: Any) -> tuple[list[str], bool]:
            end = time.thread_time() + 0.03
            while time.thread_time() < end:
                pass
            return [str(self.files[0])], True

        watch = self._idle_watch()
        with (
            mock.patch.object(document_watch._WriterSampler, "sample", _burn),
            mock.patch.object(watch, "_damage", _burn),
            mock.patch.object(document_watch.random, "uniform", return_value=1.0),
        ):
            start = time.monotonic()
            watch._look_for_author()
            self.assertGreater(watch._may_look_at - start, 0.03 / document_watch._MAX_SAMPLE_SHARE - 0.005)
            start = time.monotonic()
            watch._evaluate()
            self.assertGreater(watch._may_evaluate_at - start, 0.03 / document_watch._MAX_EVALUATION_SHARE - 0.005)
            self.assertGreaterEqual(watch._next_look, watch._may_look_at, "nem uma perda nova passa do limite")

    def test_the_looks_do_not_fall_into_step_with_the_attack(self) -> None:
        """Num ritmo fixo, elas podem cair sempre no mesmo ponto do ciclo dele, com o arquivo já fechado."""
        watch, cost = self._idle_watch(), 0.03
        waits = []
        for extreme in (min, max):  # a menor e a maior espera que o sorteio pode dar
            clock = SimpleNamespace(monotonic=lambda: 1000.0, thread_time=mock.Mock(side_effect=(0.0, cost)))
            watch._interval, watch._hot_until = 0.0, math.inf
            with (
                mock.patch.object(document_watch, "time", clock),
                mock.patch.object(document_watch._WriterSampler, "sample"),
                mock.patch.object(document_watch.random, "uniform", extreme),
            ):
                watch._look_for_author()
            waits.append((watch._may_look_at - 1000.0, watch._next_look - 1000.0))
        for shortest, longest in zip(*waits, strict=True):
            self.assertGreater(longest, 2 * shortest)
            on_average = cost / (cost + (shortest + longest) / 2)
            self.assertAlmostEqual(on_average, document_watch._MAX_SAMPLE_SHARE, msg="o limite vale na média")

    def test_what_is_known_of_a_file_survives_closing_and_renaming(self) -> None:
        watch = self._idle_watch()
        path, renamed = self.files[0], self.files[0].with_suffix(".qzx")
        path.write_bytes(_noise(5000))
        watch._on_file_event(str(path), document_watch._CLOSE_WRITE, 0)
        known = watch._scrambled[str(path)]
        time.sleep(0.01)
        watch._on_file_event(str(path), document_watch._CLOSE_WRITE, 0)
        self.assertIs(watch._scrambled[str(path)], known, "outro programa, que o tinha aberto, só o fechou")
        path.rename(renamed)
        watch._on_file_event(str(path), document_watch._MOVED_FROM, 7)
        watch._on_file_event(str(renamed), document_watch._MOVED_TO, 7)
        entry = watch._scrambled[str(renamed)]
        self.assertEqual((entry.written_at, entry.document), (known.written_at, str(path)))
        renamed.write_bytes(_noise(6000))
        watch._on_file_event(str(renamed), document_watch._CLOSE_WRITE, 0)
        entry = watch._scrambled[str(renamed)]
        self.assertEqual((entry.size, entry.document), (6000, str(path)), "mudou de novo, e continua sendo ele")
        self.assertEqual(watch._replacements(), ({known.inode}, set()), "é o próprio documento, com outro nome")
        other = self.docs / "outro.enc"
        other.write_bytes(_noise(7000))
        other.replace(renamed)
        watch._on_file_event(str(renamed), document_watch._MOVED_TO, 8)
        entry = watch._scrambled[str(renamed)]
        self.assertEqual((entry.size, entry.document), (7000, ""), "outro arquivo tomou o nome dele")

    def test_a_document_renamed_more_than_once_is_still_followed(self) -> None:
        for pause in (0, 0.2):  # a vigia vê a mudança de nome depois ou antes de o conteúdo mudar
            with self.subTest(pause=pause):
                for path in self.files[:6]:
                    path.write_text(_TEXT)
                self.reported.clear()
                self._watch()
                renamed = [path.rename(path.with_suffix(".parte")) for path in self.files[:6]]
                renamed = [path.rename(path.with_suffix(".qzx")) for path in renamed]
                time.sleep(pause)
                for path in renamed:
                    path.write_bytes(_noise(5000))
                self.assertTrue(self.reported.wait(5))
                self.watcher.stop()

    def test_a_renamed_folder_keeps_what_is_known_of_its_files(self) -> None:
        """Preparar uma pasta com outro nome, ou renomeá-la e depois apagá-la, não é perder documentos."""
        for name in ("refeita", "apagada"):
            with self.subTest(name):
                folder, final = self.docs / "nova", self.docs / "pronta"
                folder.mkdir()
                pages = [folder / f"p{number}.html" for number in range(8)]
                for path in pages:
                    path.write_text(_TEXT)
                self._watch()
                if name == "refeita":
                    for path in pages:
                        path.unlink()
                for number in range(8):
                    (folder / f"{number}.bin").write_bytes(_noise(5000))
                if name == "refeita":
                    for path in pages:
                        path.write_text(_TEXT)
                time.sleep(0.2)
                folder.rename(final)
                time.sleep(0.2)
                if name == "apagada":
                    shutil.rmtree(final)
                self.assertFalse(self.reported.wait(2.5))
                self.watcher.stop()
                shutil.rmtree(final, ignore_errors=True)

    def test_everything_known_follows_the_folder_that_was_renamed(self) -> None:
        watch, reader = self._idle_watch(), {document_watch.ProcessRef(1, 1)}
        entry = document_watch._Scrambled(1.0, (1, 1), 5000, 1.0)
        inside, beside = "/d/a/sub/x", "/d/ab/x"  # a segunda não é a pasta que mudou de nome
        for path in (inside, beside):
            watch._scrambled[path] = entry._replace(document=f"{path}.txt")
            watch._old_names[path] = (1.0, f"{path}.txt")
            watch._removed[path] = watch._created[path] = 1.0
            watch._counted.add(path)
            watch._sampler.sizes[path] = 5000
            watch._sampler._readers[path] = watch._sampler._read[path] = reader
        watch._held = DamageReport([inside, beside])
        watch._follow_renamed_folder("/d/a", "/e")
        now = {"/e/sub/x", beside}
        for known in (watch._scrambled, watch._old_names, watch._removed, watch._created, *watch._sampler.by_path):
            self.assertEqual(set(known), now)
        self.assertEqual((watch._counted, set(watch._held.paths)), (now, now))
        names = {path: (entry.document, watch._old_names[path][1]) for path, entry in watch._scrambled.items()}
        self.assertEqual(names, {path: (f"{path}.txt", f"{path}.txt") for path in now})

    def test_a_renamed_folder_does_not_hide_who_replaced_its_documents(self) -> None:
        """Com três documentos por pasta, o aviso só vem quando a primeira já mudou de nome."""
        self.config.update(pause_policy="auto_pause")
        documents = [self.docs / f"p{number}/{name}.txt" for number in range(10) for name in "abc"]
        for path in documents:
            path.parent.mkdir(exist_ok=True)
            path.write_text(_TEXT)
        self._watch()
        folder = "os.path.dirname(path)"
        renames = f"os.unlink(path)\n    if index % 3 == 2: os.rename({folder}, {folder} + '-ok')\n"
        attack = self._launch(_RENAMING.replace("os.unlink(path)\n", renames), *map(str, documents))
        self.assertTrue(self.reported.wait(10))
        self.assertEqual(process_state(attack.pid), "T")

    def test_a_document_renamed_and_erased_later_is_lost(self) -> None:
        """Quem guarda o original com outro nome até terminar também perde o documento, se o apagar."""
        self._watch()
        for path in self.files[:8]:
            kept = path.rename(path.with_suffix(".velho"))
            path.with_suffix(".qzx").write_bytes(_noise(5000))
            kept.unlink()
        self.assertTrue(self.reported.wait(5))
        self.assertEqual(set(self.reports[0].paths), set(map(str, self.files[:8])))

    def test_a_document_saved_through_a_copy_with_another_name_is_not_lost(self) -> None:
        """Muitos editores renomeiam o original, gravam a versão nova e só então apagam a antiga."""
        self._watch()
        for number, path in enumerate(self.files[:8]):
            (path.parent / f"{number}.bin").write_bytes(_noise(5000))
            kept = path.rename(path.with_suffix(".txt~"))
            path.write_text(_TEXT)
            kept.unlink()
        self.assertFalse(self.reported.wait(2.5))

    def test_temporary_documents_are_not_lost(self) -> None:
        """Nem os que só existiram de passagem, nem um arquivo opaco gravado com esse nome e depois renomeado."""
        self._watch()
        for number in range(8):
            (self.docs / f"{number}.bin").write_bytes(_noise(5000))
            draft = self.docs / f"rascunho{number}.txt"
            draft.touch()
            draft.unlink()
            draft.write_bytes(_noise(5000))
            draft.rename(self.docs / f"pronto{number}.enc")
        self.assertFalse(self.reported.wait(2.5))

    def test_an_alert_on_its_way_survives_the_end_of_the_window(self) -> None:
        """Enquanto a vigia espera pelo programa, as primeiras perdas podem vencer."""
        with mock.patch.object(document_watch, "_WINDOW_SECONDS", 3.0):
            self._watch()
            for path in self.files[:4]:
                path.write_bytes(_noise(5000))
            time.sleep(2.5)
            self.files[4].write_bytes(_noise(5000))
            for _step in range(20):  # e o usuário continua trabalhando
                (self.docs / "notas.md").write_text(_TEXT)
                time.sleep(0.1)
            self.assertEqual([len(report.paths) for report in self.reports], [5])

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

    def test_the_same_documents_are_counted_only_once(self) -> None:
        """Se os arquivos cifrados mudarem de nome depois do aviso, a vigia conta de novo os mesmos documentos."""
        paths = list(map(str, self.files))
        self.service.handle_damage(DamageReport(paths[:8]))
        self.service.handle_damage(DamageReport(paths[2:9]))
        (item,) = self.pending.list_open()
        self.assertEqual((item.metadata["total"], item.affected_paths), (9, paths[:9]))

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
