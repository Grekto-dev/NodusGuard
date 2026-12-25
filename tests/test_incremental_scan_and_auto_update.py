"""Verificação rápida incremental, atualização automática de assinaturas e autoria dos registros."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from mintsec import scan_cache
from mintsec.auth import AuthorizationError, CallerAuthorizer
from mintsec.config import ConfigStore
from mintsec.history import HistoryStore
from mintsec.incident import IncidentManager
from mintsec.pending import PendingStore
from mintsec.runner import CommandResult
from mintsec.scan_cache import FileSignature, ScanCache, TrustedFilesystems, reverify_period_seconds
from mintsec.services import antimalware as am_mod
from mintsec.services.antimalware import AUTO_UPDATE_ACTION
from mintsec.services.catalog import SuiteController
from mintsec.services.daemon import ModuleDBusService

DAY = 86_400.0


class _ClamRunner:
    """Simula o clamscan 1.x: um veredito por arquivo, lido de --file-list ou dos argumentos."""

    def __init__(self) -> None:
        self.scanned: list[list[str]] = []
        self.verdicts: dict[str, str | None] = {}
        self.stderr = ""
        self.fail_code: int | None = None
        self.on_file = None
        self.freshclam_code = 0
        self.freshclam_calls = 0
        self.system_updater = "inactive"

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in ("clamscan", "freshclam") else None

    def run(self, argv, *, timeout=None, env=None, on_line=None, cancel_event=None) -> CommandResult:
        name = Path(argv[0]).name
        if name == "freshclam":
            self.freshclam_calls += 1
            return CommandResult(tuple(argv), self.freshclam_code, "daily.cld updated", "ERROR: NotifyClamd: aviso")
        if name == "systemctl":
            return CommandResult(tuple(argv), 0, f"{self.system_updater}\n", "")
        if name == "dpkg-query":
            return CommandResult(tuple(argv), 0, "install ok installed\t1.5.5\n", "")
        if name != "clamscan":
            return CommandResult(tuple(argv), 1, "", "")

        listing = next((a.split("=", 1)[1] for a in argv if a.startswith("--file-list=")), None)
        if listing is not None:
            paths = [os.fsdecode(p) for p in Path(listing).read_bytes().split(b"\n") if p]
        else:
            paths = list(argv[argv.index("--") + 1 :])
        # Nomes hostis chegam como links de nome simples; as asserções tratam do arquivo real
        real = {p: os.readlink(p) if os.path.islink(p) else p for p in paths}
        self.scanned.append(list(real.values()))
        if self.fail_code is not None:
            return CommandResult(tuple(argv), self.fail_code, "", self.stderr)

        code = 0
        for path in paths:
            if cancel_event is not None and cancel_event.is_set():
                return CommandResult(tuple(argv), -15, "", "", cancelled=True)
            if self.on_file is not None:
                self.on_file(real[path])
            if not os.path.lexists(path):
                code = 2
                on_line(f"WARNING: {path}: Can't access file")
                continue
            verdict = self.verdicts.get(real[path], self.verdicts.get(Path(real[path]).name, "OK"))
            if verdict is None:
                continue
            if verdict.endswith("FOUND"):
                code = max(code, 1)
            for line in f"{path}: {verdict}".encode("utf-8", "surrogateescape").decode("utf-8", "replace").split("\n"):
                on_line(line)
        return CommandResult(tuple(argv), code, "", self.stderr)

    def last_names(self) -> set[str]:
        return {Path(p).name for p in self.scanned[-1]}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.docs = self.root / "home" / "Documents"
        self.docs.mkdir(parents=True)
        self.db_dir = self.root / "clamdb"
        self.db_dir.mkdir()
        self._publish_db("v1")
        self.runner = _ClamRunner()
        self.ctrl = self._controller()
        self.svc = self.ctrl.antimalware
        for patcher in (
            mock.patch.object(am_mod.Path, "home", return_value=self.root / "home"),
            # Os arquivos do teste acabaram de ser criados; a janela real é coberta à parte
            mock.patch.object(am_mod, "RACY_WINDOW_SECONDS", 0.0),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _controller(self, authorizer: CallerAuthorizer | None = None) -> SuiteController:
        return SuiteController(
            config_store=ConfigStore(self.root / "settings.json"),
            pending_store=PendingStore(self.root / "pending.json"),
            history_store=HistoryStore(self.root / "history.db"),
            incident_manager=IncidentManager(self.root / "incidents"),
            runner=self.runner,
            authorizer=authorizer or CallerAuthorizer(test_decision=True),
            data_dir=self.root / "data",
            clamav_db_dir=self.db_dir,
        )

    def _publish_db(self, content: str) -> None:
        (self.db_dir / "daily.cld").write_text(content * 3, encoding="utf-8")

    def _files(self, *names: str) -> None:
        for name in names:
            (self.docs / name).write_text(f"conteudo {name}", encoding="utf-8")
        time.sleep(0.02)  # garante ctime anterior ao início da verificação

    def _age(self, days: float) -> mock._patch:
        """Simula o relógio adiantado em `days` dias."""
        real = time.time
        return mock.patch.object(am_mod.time, "time", side_effect=lambda: real() + days * DAY)


class IncrementalScanTests(_Base):
    def test_second_scan_skips_unchanged_and_reads_new_or_modified(self) -> None:
        self._files("a.txt", "b.txt", "c.txt")
        first = self.svc.run_scan(scope="quick")
        self.assertEqual((first.items_scanned, first.items_unchanged), (3, 0))
        self.assertFalse(first.incomplete)

        calls = len(self.runner.scanned)
        second = self.svc.run_scan(scope="quick")
        self.assertEqual((second.items_scanned, second.items_unchanged), (0, 3))
        self.assertFalse(second.incomplete)
        self.assertEqual(len(self.runner.scanned), calls, "sem pendências o clamscan nem deve abrir")

        self._files("d.txt")
        # Mesmo tamanho e mtime forjado: o ctime denuncia a troca de conteúdo
        target = self.docs / "b.txt"
        before = target.stat()
        target.write_text("X" * before.st_size, encoding="utf-8")
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
        time.sleep(0.02)
        third = self.svc.run_scan(scope="quick")
        self.assertEqual(self.runner.last_names(), {"b.txt", "d.txt"})
        self.assertEqual((third.items_scanned, third.items_unchanged), (2, 2))

    def test_other_scopes_always_read_everything(self) -> None:
        self._files("a.txt")
        self.svc.run_scan(scope="quick")
        for scope, paths in (("full", None), ("custom", [str(self.docs)])):
            res = self.svc.run_scan(scope=scope, paths=paths)
            self.assertEqual(res.items_unchanged, 0)
        self.assertEqual(self.runner.scanned[-2:], [[str(self.docs / "a.txt")]] * 2)

    def test_new_signatures_recheck_recent_files_now_and_old_files_in_rotation(self) -> None:
        names = [f"f{i}.txt" for i in range(40)]
        self._files(*names)
        self.svc.run_scan(scope="quick")

        self._publish_db("v2-nova")
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 40, "arquivos recentes")

        reread: set[str] = set()
        per_day: list[int] = []
        for day in range(4, 8):
            self._publish_db(f"base-{day}" * day)
            with self._age(day):
                res = self.svc.run_scan(scope="quick")
            self.assertEqual(res.items_scanned + res.items_unchanged, 40)
            per_day.append(res.items_scanned)
            if res.items_scanned:
                reread |= self.runner.last_names()
        self.assertEqual(reread, set(names), "todos relidos em até 7 dias")
        self.assertLess(max(per_day), 40, "o custo é diluído entre os dias")

    def test_same_signatures_do_not_trigger_rotation(self) -> None:
        self._files("a.txt")
        self.svc.run_scan(scope="quick")
        with self._age(20):
            self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 0)

    def test_detected_unreadable_and_unanswered_files_are_never_cached(self) -> None:
        self._files("ok.txt", "virus.bin", "negado.key", "mudo.dat")
        self.runner.verdicts = {
            "virus.bin": "Eicar-Test-Signature FOUND",
            "negado.key": "Access denied",
            "mudo.dat": None,
        }
        first = self.svc.run_scan(scope="quick")
        self.assertTrue(first.incomplete)
        self.assertEqual([Path(d.path).name for d in first.detections], ["virus.bin"])
        self.assertEqual({Path(i["path"]).name for i in first.unverified_items}, {"negado.key", "mudo.dat"})
        self.svc.run_scan(scope="quick")
        self.assertEqual(self.runner.last_names(), {"virus.bin", "negado.key", "mudo.dat"})

    def test_file_changed_during_scan_or_just_before_it_is_read_again(self) -> None:
        self._files("a.txt", "b.txt")

        def _touch_during(path: str) -> None:
            if path.endswith("a.txt"):
                Path(path).write_text("trocado durante a leitura", encoding="utf-8")

        self.runner.on_file = _touch_during
        self.svc.run_scan(scope="quick")
        self.runner.on_file = None
        self.svc.run_scan(scope="quick")
        self.assertEqual(self.runner.last_names(), {"a.txt"})

        self._files("recente.txt")
        with mock.patch.object(am_mod, "RACY_WINDOW_SECONDS", 60.0):
            self.svc.run_scan(scope="quick")
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)

    def test_deleted_during_scan_is_not_an_error_but_engine_failure_is(self) -> None:
        self._files("a.txt", "some.txt")
        self.runner.on_file = lambda p: p.endswith("some.txt") and os.path.lexists(p) and os.unlink(p)
        res = self.svc.run_scan(scope="quick")
        self.assertFalse(res.incomplete)
        self.assertIsNone(res.error_message)

        self.runner.on_file = None
        self._files("novo.txt")
        self.runner.fail_code, self.runner.stderr = 2, "ERROR: Can't open database"
        broken = self.svc.run_scan(scope="quick")
        self.assertTrue(broken.incomplete)
        self.assertIn("database", broken.error_message or "")
        self.runner.fail_code, self.runner.stderr = None, ""
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)

    def test_unreliable_engine_run_is_not_cached(self) -> None:
        self._files("a.txt")
        self.runner.stderr = "LibClamAV Error: cli_gentempfd_with_prefix: Can't create temporary file /x: No space"
        self.assertTrue(self.svc.run_scan(scope="quick").incomplete)
        self.runner.stderr = ""
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)

    def test_scan_time_limit_makes_ok_unverified(self) -> None:
        # O clamscan responde OK ao estourar o prazo, mesmo que o tempo tenha passado em pausa
        self._files("a.txt", "lento.zip")
        real, jump = time.time, [0.0]

        def _pause_on_slow(path: str) -> None:
            if path.endswith("lento.zip"):
                jump[0] += am_mod._MAX_SCANTIME_SECONDS

        self.runner.on_file = _pause_on_slow
        with mock.patch.object(am_mod.time, "time", side_effect=lambda: real() + jump[0]):
            for scope, paths in (("quick", None), ("custom", [str(self.docs / "lento.zip")])):
                res = self.svc.run_scan(scope=scope, paths=paths)
                self.assertTrue(res.incomplete, scope)
                self.assertEqual([Path(i["path"]).name for i in res.limit_hits], ["lento.zip"])
        self.runner.on_file = None
        self.svc.run_scan(scope="quick")
        self.assertEqual(self.runner.last_names(), {"lento.zip"})

    def test_errors_in_names_read_apart_are_not_forgiven(self) -> None:
        self._files("a.txt", "nota\nfiscal.zip")
        self.runner.verdicts = {"nota\nfiscal.zip": "Can't write to file ERROR"}
        res = self.svc.run_scan(scope="quick")
        self.assertTrue(res.incomplete)
        self.assertTrue(res.unverified_items)

    def test_batches_are_saved_as_they_finish_and_only_when_reliable(self) -> None:
        self._files(*[f"f{i}.txt" for i in range(10)])
        with mock.patch.object(am_mod, "_FILE_LIST_CHUNK", 4):
            # O app "morre" no terceiro lote: os dois primeiros já estão guardados
            def _die(_path: str) -> None:
                if len(self.runner.scanned) == 3:
                    raise KeyboardInterrupt

            self.runner.on_file = _die
            with self.assertRaises(KeyboardInterrupt):
                self.svc.run_scan(scope="quick")
            self.runner.on_file = None
            self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 3)

    def test_locked_cache_is_kept(self) -> None:
        self._files("a.txt")
        self.svc.run_scan(scope="quick")
        inode = self.svc.scan_cache_path.stat().st_ino
        with mock.patch.object(ScanCache, "_open", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)
        self.assertEqual(self.svc.scan_cache_path.stat().st_ino, inode)
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 0)

    def test_hostile_names_cannot_forge_a_clean_result(self) -> None:
        self._files("alvo.txt")
        # Pasta "x\n" contendo o caminho completo do alvo: a saída traz uma linha "<alvo>: OK"
        decoy = Path(f"{self.docs}/x\n{self.docs}/alvo.txt")
        decoy.parent.mkdir(parents=True)
        decoy.write_text("isca", encoding="utf-8")
        Path(os.fsdecode(os.fsencode(self.docs) + b"/ruim\xff.txt")).write_text("bytes", encoding="utf-8")
        Path(os.fsdecode(os.fsencode(self.docs) + b"/ruim\xfe.txt")).write_text("bytes", encoding="utf-8")
        time.sleep(0.02)
        self.runner.verdicts = {str(self.docs / "alvo.txt"): None}
        first = self.svc.run_scan(scope="quick")
        self.assertTrue(first.incomplete)
        self.assertEqual([i["path"] for i in first.unverified_items], [str(self.docs / "alvo.txt")])
        self.assertEqual(first.items_scanned, 3)
        self.runner.verdicts = {}
        self.svc.run_scan(scope="quick")
        self.assertEqual(self.runner.scanned[1], [str(self.docs / "alvo.txt")])

    def test_threat_with_undecodable_name_keeps_the_real_path(self) -> None:
        raw = os.fsdecode(os.fsencode(self.docs) + b"/conta\xe9\n.exe")
        Path(raw).write_text("x", encoding="utf-8")
        self.runner.verdicts = {raw: "Eicar FOUND"}
        for scope, paths in (("quick", None), ("custom", [str(self.docs)]), ("download", [raw])):
            res = self.svc.run_scan(scope=scope, paths=paths)
            self.assertEqual([d.path for d in res.detections], [raw], scope)
        # Sobrevive à gravação em JSON e ao histórico, e o texto exibido é seguro
        pending = PendingStore(self.root / "pending.json").list_open()[0]
        self.assertEqual(pending.affected_paths, [raw])
        self.assertEqual(pending.app_name, "conta\ufffd\ufffd.exe")
        item = self.svc.quarantine_file(raw, detection_name="Eicar", confirmed=True, pending_id=pending.pending_id)
        self.assertFalse(os.path.lexists(raw))
        self.assertEqual(self.ctrl.pending_store.count_open(), 0)
        self.svc.restore_quarantined(item.item_id)
        self.assertTrue(os.path.lexists(raw))

    def test_unreadable_folder_and_deep_folders_in_every_scope(self) -> None:
        deep = self.docs.joinpath(*["d"] * 30)
        deep.mkdir(parents=True)
        (deep / "fundo.txt").write_text("x", encoding="utf-8")
        closed = self.docs / "fechada"
        closed.mkdir()
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        for scope, paths in (("quick", None), ("custom", [str(self.docs)])):
            res = self.svc.run_scan(scope=scope, paths=paths)
            self.assertEqual(self.runner.last_names(), {"fundo.txt"}, scope)
            self.assertEqual([i["path"] for i in res.inaccessible_items], [str(closed)], scope)

    def test_files_above_the_engine_limit_are_never_reported_clean(self) -> None:
        self._files("a.txt")
        with (self.docs / "enorme.iso").open("wb") as handle:
            handle.truncate(2001 * 1024**2)
        for _ in range(2):
            res = self.svc.run_scan(scope="quick")
            self.assertTrue(res.incomplete)
            self.assertEqual([Path(i["path"]).name for i in res.limit_hits], ["enorme.iso"])
        self.assertEqual(self.runner.last_names(), {"enorme.iso"}, "não entra no cache")

    def test_exclusions_do_not_reach_neighbours(self) -> None:
        for name in ("ab", "abc"):
            (self.docs / name).mkdir()
            (self.docs / name / f"{name}.txt").write_text("x", encoding="utf-8")
        self.svc.configure(exclusions=[str(self.docs / "ab")])
        for scope, paths in (("quick", None), ("custom", [str(self.docs)])):
            self.svc.run_scan(scope=scope, paths=paths)
            self.assertEqual(self.runner.last_names(), {"abc.txt"}, scope)

    def test_limits_saved_by_older_versions_are_raised(self) -> None:
        self._files("a.txt")
        self.svc.update_state(limits={"max_filesize": "100M", "max_scansize": "512M", "max_recursion": "16"})
        calls: list[list[str]] = []
        original = self.runner.run
        self.runner.run = lambda argv, **kw: calls.append(argv) or original(argv, **kw)
        self.svc.run_scan(scope="custom", paths=[str(self.docs)])
        self.assertTrue(any("--max-filesize=2000M" in argv for argv in calls))

    def test_cancelled_scan_keeps_partial_progress_and_file_list_is_removed(self) -> None:
        self._files(*[f"f{i}.txt" for i in range(10)])
        cancel = threading.Event()
        seen: list[str] = []

        def _stop_midway(path: str) -> None:
            seen.append(path)
            if len(seen) == 6:
                cancel.set()

        self.runner.on_file = _stop_midway
        tmp_dir = self.root / "tmpdir"
        tmp_dir.mkdir()
        with mock.patch.object(tempfile, "tempdir", str(tmp_dir)):
            res = self.svc.run_scan(scope="quick", cancel_event=cancel)
        self.assertTrue(res.cancelled)
        self.assertEqual(list(tmp_dir.iterdir()), [])
        self.runner.on_file = None
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 4)

    def test_limits_exclusions_links_and_unreadable_dirs(self) -> None:
        self._files("a.txt", "b.txt")
        skipped = self.docs / "ignorada"
        skipped.mkdir()
        (skipped / "x.txt").write_text("x", encoding="utf-8")
        (self.docs / "link").symlink_to(self.docs / "a.txt")
        (self.root / "home" / "Documentos").symlink_to(self.docs)
        self.svc.configure(exclusions=[str(skipped)])
        time.sleep(0.02)
        res = self.svc.run_scan(scope="quick")
        self.assertEqual(sorted(Path(p).name for p in self.runner.scanned[-1]), ["a.txt", "b.txt"])
        self.assertFalse(res.incomplete)

        self.svc.configure(limits={"max_filesize": "200M"})
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 2, "outros limites, outra leitura")

        if os.geteuid() != 0:
            locked = self.docs / "trancada"
            locked.mkdir()
            locked.chmod(0)
            self.addCleanup(locked.chmod, 0o700)
            blocked = self.svc.run_scan(scope="quick")
            self.assertTrue(blocked.incomplete)
            self.assertEqual(blocked.unverified_items[0]["path"], str(locked))

    def test_corrupted_symlinked_or_untrusted_cache_falls_back_to_full_read(self) -> None:
        self._files("a.txt")
        self.svc.run_scan(scope="quick")
        self.svc.scan_cache_path.write_bytes(b"isto nao e sqlite" * 100)
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 0)

        self.svc.scan_cache_path.unlink()
        victim = self.root / "vitima"
        victim.write_text("intacto", encoding="utf-8")
        self.svc.scan_cache_path.symlink_to(victim)
        self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)
        self.assertEqual(victim.read_text(encoding="utf-8"), "intacto")
        self.svc.scan_cache_path.unlink()

        with mock.patch.object(TrustedFilesystems, "is_trusted", return_value=False):
            self.svc.run_scan(scope="quick")
            self.assertEqual(self.svc.run_scan(scope="quick").items_scanned, 1)

    def test_cache_rules_clock_purge_and_mount_detection(self) -> None:
        path = self.root / "c.db"
        cache = ScanCache(path, profile="p1")
        now = time.time()
        old = FileSignature(1, 2, 3, int((now - 100 * DAY) * 1e9))
        cache.store_clean([("/x", old)], db_tag="t1", scanned_at=now)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertFalse(cache.needs_scan("/x", old, db_tag="t2", now=now + 1))
        self.assertTrue(cache.needs_scan("/x", old, db_tag="t2", now=now + reverify_period_seconds("/x") + 1))
        self.assertTrue(cache.needs_scan("/x", old, db_tag="t1", now=now - 3600), "relógio atrasado")
        cache.purge_old(now=now + 31 * DAY)
        self.assertTrue(cache.needs_scan("/x", old, db_tag="t1", now=now + 1))
        cache.close()
        for i in range(500):
            period = reverify_period_seconds(f"/arquivo/{i}")
            self.assertTrue(scan_cache.REVERIFY_MIN_DAYS * DAY <= period <= scan_cache.REVERIFY_MAX_DAYS * DAY)

        info = self.root / "mountinfo"
        info.write_text(
            "1 0 8:1 / / rw - ext4 /dev/a rw\n"
            "2 1 8:2 / /mnt/Meu\\040Disco rw shared:1 - fuseblk /dev/b rw\n"
            "3 1 8:3 / /mnt/Meu rw - vfat /dev/c rw\n",
            encoding="utf-8",
        )
        fs = TrustedFilesystems(info)
        self.assertTrue(fs.is_trusted(1, "/mnt/MeuOutro"))
        self.assertFalse(fs.is_trusted(2, "/mnt/Meu Disco/pasta"))
        self.assertFalse(fs.is_trusted(3, "/mnt/Meu"))

    def test_scan_does_not_overwrite_signature_update_finished_meanwhile(self) -> None:
        self._files("a.txt")
        stamp = "2026-12-25T10:00:00-03:00"
        self.runner.on_file = lambda _p: self.svc.update_state(last_signature_update_at=stamp)
        self.svc.run_scan(scope="quick")
        state = self.svc._load_state()
        self.assertEqual(state["last_signature_update_at"], stamp)
        self.assertEqual(state["last_scan"]["items_scanned"], 1)


class HistoryAttributionTests(_Base):
    def test_automatic_scans_are_attributed_to_suite_and_localized(self) -> None:
        from mintsec_ui.i18n import localize_text

        self._files("a.txt")
        self.svc.run_scan(scope="quick")
        self.svc.run_scan(scope="quick", initiated_by="schedule")
        auto, manual = self.ctrl.history_store.query(module_id="antimalware", limit=2)
        if auto.actor != "suite":
            auto, manual = manual, auto
        self.assertEqual((auto.actor, manual.actor), ("suite", "user"))
        self.assertEqual(localize_text(auto.action, "en"), "Automatic quick scan (0 item(s))")
        self.assertEqual(localize_text(auto.reason, "en"), "Finished with 0 detection(s). · 1 unchanged file(s)")
        self.assertEqual(localize_text(manual.action, "en"), "quick scan (1 item(s))")
        with self.assertRaises(ValueError):
            self.svc.run_scan(scope="quick", initiated_by="outro")


class AutoSignatureUpdateTests(_Base):
    def _make_db_old(self, hours: float) -> None:
        past = time.time() - hours * 3600
        os.utime(self.db_dir / "daily.cld", (past, past))

    def test_due_rules_follow_switch_age_pause_and_retry(self) -> None:
        self.svc.enable()
        self.assertFalse(self.ctrl.is_auto_db_update_due(), "base recém-publicada")
        self._make_db_old(13)
        self.assertTrue(self.ctrl.is_auto_db_update_due())
        for off, on in (
            ({"auto_db_update_enabled": False}, {"auto_db_update_enabled": True}),
            ({"game_mode": True}, {"game_mode": False}),
        ):
            self.ctrl.config_store.update(**off)
            self.assertFalse(self.ctrl.is_auto_db_update_due())
            self.ctrl.config_store.update(**on)
        now = datetime.now().astimezone()
        self.svc.update_state(last_auto_update_attempt_at=now.isoformat())
        self.assertFalse(self.ctrl.is_auto_db_update_due())
        self.assertTrue(self.ctrl.is_auto_db_update_due(now=now + timedelta(hours=3, minutes=1)))
        self.svc.update_state(last_auto_update_attempt_at=(now + timedelta(days=9)).isoformat())
        self.assertTrue(self.ctrl.is_auto_db_update_due(), "data futura não trava a atualização")
        self.svc.update_state(last_auto_update_attempt_at=None)
        self.svc.disable()
        self.assertFalse(self.ctrl.is_auto_db_update_due())

    def test_run_updates_logs_success_without_warning_and_throttles(self) -> None:
        self.svc.enable()
        self._make_db_old(48)
        self.assertTrue(self.ctrl.run_auto_db_update()["ok"])
        self.assertEqual(self.runner.freshclam_calls, 1)
        self.assertFalse(self.ctrl.is_auto_db_update_due())
        entry = self.ctrl.list_app_logs()[0]
        self.assertEqual((entry.level, entry.details), ("INFO", "daily.cld updated"))
        self.assertEqual(self.ctrl.run_auto_db_update()["reason"], "throttled")
        self.assertEqual(self.runner.freshclam_calls, 1)

    def test_failures_are_logged_and_not_retried_every_minute(self) -> None:
        self.svc.enable()
        self._make_db_old(48)
        self.runner.freshclam_code = 1
        self.assertFalse(self.ctrl.run_auto_db_update()["ok"])
        self.assertEqual(self.ctrl.list_app_logs()[0].level, "ERROR")
        self.assertFalse(self.ctrl.is_auto_db_update_due())

        denied = self._controller(CallerAuthorizer(test_decision=False))
        denied.antimalware.update_state(last_auto_update_attempt_at=None)
        self.assertFalse(denied.run_auto_db_update()["ok"])
        self.assertFalse(denied.is_auto_db_update_due())
        self.assertEqual(self.runner.freshclam_calls, 1)

    def test_system_updater_takes_precedence(self) -> None:
        self.svc.enable()
        self._make_db_old(48)
        self.runner.system_updater = "active"
        self.assertEqual(self.ctrl.run_auto_db_update()["reason"], "system_updater_active")
        self.assertEqual(self.runner.freshclam_calls, 0)
        self.assertFalse(self.ctrl.is_auto_db_update_due())

    def test_dbus_method_uses_dedicated_action_without_prompt(self) -> None:
        import dbus

        class _Auth(CallerAuthorizer):
            def __init__(self) -> None:
                super().__init__(test_decision=True)
                self.calls: list[tuple[str, bool]] = []

            def get_dbus_caller_uid(self, sender_bus_name, bus=None) -> int:
                return 1000

            def require(self, action_id, *, sender_bus_name=None, caller_uid=None, allow_interaction=True):
                self.calls.append((action_id, allow_interaction))
                return super().require(action_id, caller_uid=caller_uid)

        auth = _Auth()
        ctrl = self._controller(auth)
        self._make_db_old(48)
        with mock.patch("dbus.service.BusName"), mock.patch("dbus.service.Object.__init__", return_value=None):
            services = {
                mid: ModuleDBusService(controller=ctrl, module_id=mid, idle_exit_secs=0, bus=mock.MagicMock())
                for mid in ("antimalware", "firewall")
            }
        exported = services["antimalware"]._exported
        self.assertTrue(json.loads(exported.AutoUpdateSignatures(sender=":1.9"))["ok"])
        self.assertEqual(json.loads(exported.AutoUpdateSignatures(sender=":1.9"))["reason"], "throttled")
        self.assertEqual(self.runner.freshclam_calls, 1)
        self.assertEqual(set(auth.calls), {(AUTO_UPDATE_ACTION, False)})
        with self.assertRaises(dbus.DBusException):
            services["firewall"]._exported.AutoUpdateSignatures(sender=":1.9")

    def test_policy_allows_only_active_session_and_manual_update_still_needs_admin(self) -> None:
        import xml.etree.ElementTree as ET

        policy = Path(__file__).resolve().parents[1] / "polkit/org.mintsecurity.suite.policy"
        rules = {
            a.attrib["id"]: tuple(a.findtext(f"defaults/{k}") for k in ("allow_any", "allow_inactive", "allow_active"))
            for a in ET.parse(policy).getroot().findall("action")
        }
        self.assertEqual(rules[AUTO_UPDATE_ACTION], ("no", "no", "yes"))
        self.assertEqual(rules["org.mintsecurity.antimalware.update-db"], ("no", "no", "auth_admin_keep"))

    def test_local_call_without_authorization_is_refused(self) -> None:
        denied = self._controller(CallerAuthorizer(test_decision=False))
        with self.assertRaises(AuthorizationError):
            denied.antimalware.auto_update_signatures()


_WINDOW_SCRIPT = """
import sys, tempfile, time, os
from pathlib import Path
from unittest import mock
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
Gtk.init([])
import test_incremental_scan_and_auto_update as t
from mintsec_ui.window import SuiteWindow

case = t._Base()
case.setUp()
try:
    case.ctrl.config_store.update(first_run_completed=True, language="pt_BR")
    case.svc.enable()
    case._files("a.txt")
    past = time.time() - 48 * 3600
    os.utime(case.db_dir / "daily.cld", (past, past))
    win = SuiteWindow(None, controller=case.ctrl, initial_width=1000, initial_height=700)

    with mock.patch.object(SuiteWindow, "_network_available", return_value=False):
        case.ctrl.config_store.update(auto_quick_scan_enabled=False)
        win._on_periodic_tick()
        assert case.runner.freshclam_calls == 0, "sem rede não tenta"
        case.ctrl.config_store.update(auto_quick_scan_enabled=True)

    with mock.patch.object(SuiteWindow, "_network_available", return_value=True):
        win._on_periodic_tick()
        assert (case.runner.freshclam_calls, len(case.runner.scanned)) == (1, 0), "base antes da verificação"
        assert not win._updating_db and win.home_page.update_db_btn.get_sensitive()
        win._on_periodic_tick()
        assert (case.runner.freshclam_calls, len(case.runner.scanned)) == (1, 1)
        win._on_periodic_tick()
        assert len(case.runner.scanned) == 1, "só repete quando vencer"

        # Falha que nem consegue ser gravada não vira uma tentativa por minuto
        with mock.patch.object(case.ctrl, "is_auto_scan_due", return_value=True), mock.patch.object(
            case.svc, "run_scan", side_effect=OSError("disco cheio")
        ) as failing:
            win._on_periodic_tick()
            win._on_periodic_tick()
            assert failing.call_count == 1
        win._auto_update_not_before = 0.0
        with mock.patch.object(case.ctrl, "is_auto_db_update_due", return_value=True), mock.patch.object(
            case.ctrl, "run_auto_db_update", side_effect=OSError("disco cheio")
        ) as failing:
            win._on_periodic_tick()
            win._on_periodic_tick()
            assert failing.call_count == 1 and not win._updating_db
    messages = [e.message for e in case.ctrl.list_app_logs()]
    assert "Concluída: 1 item(ns) lido(s), 0 detecção(ões)." in messages, messages
    assert not win._auto_scanning
    win.destroy()
finally:
    case.doCleanups()
print("AUTO_TICK_OK")
"""


class WindowAutomationTests(unittest.TestCase):
    def test_tick_updates_signatures_before_scanning_and_logs_completion(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        num = next(n for n in range(150, 190) if not Path(f"/tmp/.X{n}-lock").exists())
        xephyr = subprocess.Popen(
            ["Xephyr", f":{num}", "-screen", "1100x800", "-ac", "-noreset"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            sock = Path(f"/tmp/.X11-unix/X{num}")
            for _ in range(100):
                if sock.exists():
                    break
                time.sleep(0.1)
            self.assertTrue(sock.exists(), "Xephyr não iniciou")
            env = {
                **os.environ,
                "DISPLAY": f":{num}",
                "MINTSEC_DISABLE_TRAY": "1",
                "PYTHONPATH": f"{repo / 'src'}:{repo / 'tests'}",
            }
            res = subprocess.run(
                [sys.executable, "-c", _WINDOW_SCRIPT], env=env, capture_output=True, text=True, timeout=60, check=False
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("AUTO_TICK_OK", res.stdout)
        finally:
            xephyr.terminate()
            xephyr.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
