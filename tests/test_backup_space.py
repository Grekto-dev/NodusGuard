"""Cópias pessoais com o restic real: espaço previsto, limite respeitado e nada fora do destino."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from mintsec import restic_repo
from mintsec.auth import CallerAuthorizer
from mintsec.backup_plan import SourceSelection, literal_pattern
from mintsec.config import ConfigStore
from mintsec.contracts import load_manifests
from mintsec.history import HistoryStore
from mintsec.incident import IncidentManager
from mintsec.pending import PendingStore
from mintsec.restic_repo import (
    BackupError,
    DestinationUnavailable,
    SpaceLimitReached,
    WrongPassword,
    folder_size,
    space_allowance,
)
from mintsec.runner import CommandResult
from mintsec.services.recovery import RecoveryService

MIB = 1024**2
PASSWORD = "segredo de teste"


class _Keyring:
    def __init__(self) -> None:
        self.saved: dict[str, str] = {}

    def save(self, repo: str, password: str) -> None:
        self.saved[repo] = password

    def load(self, repo: str) -> str | None:
        return self.saved.get(repo)

    def forget(self, repo: str) -> None:
        self.saved.pop(repo, None)


class BackupCase(unittest.TestCase):
    """Serviço de cópias com uma pasta de documentos e um destino descartáveis."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.docs = self.root / "home" / "Documentos"
        self.docs.mkdir(parents=True)
        self.disk = self.root / "disco externo"
        self.disk.mkdir()
        self.repo = self.disk / "copias"
        self.cache = self.root / "cache"
        env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.cache)})
        env.start()
        self.addCleanup(env.stop)
        self.svc = RecoveryService(
            manifest=load_manifests()["recovery"],
            config_store=ConfigStore(self.root / "settings.json"),
            pending_store=PendingStore(self.root / "pending.json"),
            history_store=HistoryStore(self.root / "history.db"),
            incident_manager=IncidentManager(self.root / "incidents"),
            authorizer=CallerAuthorizer(test_decision=True),
            data_dir=self.root / "data",
        )
        self.svc.secrets = _Keyring()
        self.svc.configure(repo_path=str(self.repo), repo_type="local", include_paths=[str(self.docs)])

    def _write(self, name: str, mib: float = 0.0, text: str = "") -> Path:
        path = self.docs / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(int(mib * MIB)) if mib else text.encode())
        return path

    def _limit(self, size: int | None) -> None:
        patcher = mock.patch.object(self.svc, "_limit_bytes", return_value=size)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _ids(self) -> list[str]:
        return [s.snapshot_id for s in self.svc.list_snapshots(password=PASSWORD)]


@unittest.skipUnless(shutil.which("restic"), "restic não instalado")
class BackupSpaceTests(BackupCase):
    def test_estimate_matches_what_is_written_and_repeats_cost_nothing(self) -> None:
        self._write("foto.jpg", mib=6)
        self._write("texto.txt", text="linha repetida\n" * 400_000)
        self._write("projeto/node_modules/pacote/index.js", mib=3)
        self.svc.init_repository(password=PASSWORD)
        empty = folder_size(self.repo)

        estimate = self.svc.estimate_backup(password=PASSWORD)
        self.assertEqual(folder_size(self.repo), empty, "calcular não grava nada")
        self.assertEqual(estimate["files"], 2, "node_modules fica de fora")
        self.assertTrue(estimate["fits"])
        self.assertTrue(estimate["same_disk"])

        first = self.svc.backup_now(password=PASSWORD)
        grown = folder_size(self.repo) - empty
        self.assertAlmostEqual(grown, estimate["added_bytes"], delta=0.1 * MIB)
        self.assertLess(grown, 6.5 * MIB, "o texto repetitivo é comprimido")
        self.assertEqual(first["snapshots"], 1)

        self.svc.backup_now(password=PASSWORD)
        self.assertLess(folder_size(self.repo) - empty - grown, 0.1 * MIB)
        self.assertFalse(self.cache.exists(), "nada é guardado fora do destino")

    def test_backup_over_limit_writes_nothing_and_keeps_history(self) -> None:
        self._write("a.bin", mib=2)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self._write("b.bin", mib=1)
        self.svc.backup_now(password=PASSWORD)
        before, ids = folder_size(self.repo), self._ids()
        done_at = self.svc._load_state()["last_backup_at"]

        self._write("enorme.bin", mib=8)
        self._limit(before + 4 * MIB)
        with self.assertRaises(SpaceLimitReached) as caught:
            self.svc.backup_now(password=PASSWORD)
        self.assertIn("Nada foi gravado", str(caught.exception))
        self.assertEqual((folder_size(self.repo), self._ids()), (before, ids))
        self.assertEqual(self.svc._load_state()["last_backup_at"], done_at)

    def test_oldest_copies_make_room_but_latest_is_kept(self) -> None:
        self.svc.configure(retention="long")
        self.svc.init_repository(password=PASSWORD)
        for name in ("um.bin", "dois.bin", "tres.bin"):
            for old in self.docs.glob("*.bin"):
                old.unlink()
            self._write(name, mib=4)
            with mock.patch.object(restic_repo.ResticRepository, "expired", return_value=[]):
                self.svc.backup_now(password=PASSWORD)
        ids = self._ids()
        self.assertEqual(len(ids), 3)

        self._write("quatro.bin", mib=4)
        self._limit(int(12.5 * MIB))
        with mock.patch.object(restic_repo.ResticRepository, "expired", return_value=[]):
            self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self._ids()[:-1], ids[1:], "só a mais antiga foi apagada")
        self.assertLessEqual(folder_size(self.repo), 12.5 * MIB)

    def test_growth_beyond_allowance_is_stopped_and_given_back(self) -> None:
        # Arquivos podem crescer entre o cálculo e a cópia: a vigia é a última barreira
        self._write("grande.bin", mib=300)
        self.svc.init_repository(password=PASSWORD)
        repo = self.svc._repository(PASSWORD)
        before = repo.used_bytes()
        with mock.patch.object(restic_repo, "_WATCH_SECONDS", 0.05), self.assertRaises(SpaceLimitReached):
            repo.backup(SourceSelection([str(self.docs)]), allowance=20 * MIB, compression="max")
        self.assertLess(repo.used_bytes() - before, 0.2 * MIB)
        self.assertEqual(repo.snapshots(), [])

    def test_leftovers_of_a_killed_backup_do_not_cost_old_copies(self) -> None:
        self._write("a.bin", mib=4)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self._write("b.bin", mib=1)
        self.svc.backup_now(password=PASSWORD)
        ids, clean = self._ids(), folder_size(self.repo)
        # Como o restic deixa ao ser morto: um pacote pela metade e outro que nenhuma cópia usa
        partial = self.repo / "data" / "ab" / f"{'ab' * 32}-tmp-123456"
        partial.write_bytes(os.urandom(5 * MIB))
        other = self.repo / "data" / "ab" / "anotacao-tmp-1"
        other.write_text("não é do restic")
        self._write("c.bin", mib=3)
        self._limit(clean + 4 * MIB)
        with mock.patch.object(restic_repo.ResticRepository, "expired", return_value=[]):
            self.svc.backup_now(password=PASSWORD)
        self.assertFalse(partial.exists())
        self.assertTrue(other.exists())
        self.assertEqual(self._ids()[:-1], ids)

    def test_prepare_destination_opens_existing_or_creates(self) -> None:
        self.assertTrue(self.svc.needs_new_repository())
        self.svc.prepare_destination(password=PASSWORD)
        self.assertFalse(self.svc.needs_new_repository())
        self.svc.prepare_destination(password=PASSWORD)
        with self.assertRaises(WrongPassword):
            self.svc.prepare_destination(password="outra")
        shutil.move(self.repo, self.root / "guardado")
        self.assertFalse(self.svc.needs_new_repository(), "desconectado não é o mesmo que novo")
        with self.assertRaises(DestinationUnavailable):
            self.svc.prepare_destination(password=PASSWORD)
        self.assertFalse(self.repo.exists())

    def test_cancelled_backup_gives_space_back(self) -> None:
        self._write("grande.bin", mib=600)
        self.svc.init_repository(password=PASSWORD)
        before = folder_size(self.repo)
        cancel = threading.Event()
        repo = self.svc._repository(PASSWORD)
        threading.Timer(0.4, cancel.set).start()
        with mock.patch.object(restic_repo, "_WATCH_SECONDS", 0.05), self.assertRaises(BackupError):
            repo.backup(SourceSelection([str(self.docs)]), allowance=None, compression="max", cancel_event=cancel)
        self.assertLess(folder_size(self.repo) - before, 0.2 * MIB)

    def test_unplugged_disk_never_receives_a_new_repository(self) -> None:
        self._write("a.txt", text="oi")
        self.svc.init_repository(password=PASSWORD)
        self.svc.remember_password(PASSWORD)
        self.svc.enable()
        self.assertTrue(self.svc.is_auto_backup_due())
        # Disco desconectado: o ponto de montagem vira uma pasta vazia no disco do sistema
        shutil.move(self.repo, self.root / "guardado")
        self.assertFalse(self.svc.is_auto_backup_due())
        for operation in (self.svc.backup_now, self.svc.estimate_backup, self.svc.test_restore):
            with self.assertRaises(DestinationUnavailable):
                operation(password=PASSWORD)
        self.assertFalse(self.repo.exists())
        shutil.rmtree(self.disk)
        with self.assertRaises(DestinationUnavailable):
            self.svc.init_repository(password=PASSWORD)

    def test_auto_backup_needs_password_and_respects_interval(self) -> None:
        self._write("a.txt", text="oi")
        self.svc.init_repository(password=PASSWORD)
        self.svc.enable()
        self.assertFalse(self.svc.is_auto_backup_due(), "sem senha guardada")
        self.svc.remember_password(PASSWORD)
        self.assertEqual(self.svc.saved_password(), PASSWORD)
        self.svc.backup_now(password=PASSWORD, initiated_by="schedule")
        self.assertFalse(self.svc.is_auto_backup_due())
        self.assertEqual(self.svc.history_store.query(module_id="recovery", limit=1)[0].actor, "suite")
        self.svc._update_state(last_backup_at=(datetime.now().astimezone() - timedelta(days=8)).isoformat())
        self.assertTrue(self.svc.is_auto_backup_due())
        self.svc.disable()
        self.assertFalse(self.svc.is_auto_backup_due())
        self.svc.configure(repo_path=str(self.disk / "outro"))
        self.assertIsNone(self.svc.saved_password())
        self.assertIsNone(self.svc._load_state()["last_backup_at"])

    def test_retention_only_deletes_our_own_copies(self) -> None:
        self._write("a.txt", text="oi")
        self.svc.init_repository(password=PASSWORD)
        self.svc.configure(retention="minimal")
        foreign = self.svc._repository(PASSWORD)
        self.assertEqual(foreign.run("backup", str(self.docs)).returncode, 0)
        for index in range(4):
            self._write("a.txt", text=f"versão {index}")
            self.svc.backup_now(password=PASSWORD)
        self.assertEqual(len(self._ids()), 3, "duas nossas e a de outro programa")
        self.assertEqual(len(foreign.snapshots(only_ours=True)), 2)

    def test_deleting_a_copy_frees_space(self) -> None:
        big = self._write("grande.bin", mib=5)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        big.unlink()
        self._write("pequeno.txt", text="oi")
        self.svc.backup_now(password=PASSWORD)
        first, second = self._ids()
        self.assertGreater(self.svc.delete_snapshots([first], password=PASSWORD), 4.5 * MIB)
        self.assertEqual(self._ids(), [second])
        self.svc.configure(repo_type="append_only_remote")
        with self.assertRaises(BackupError):
            self.svc.delete_snapshots([second], password=PASSWORD)

    def test_restore_check_reads_only_a_small_sample(self) -> None:
        self._write("relatório [final] *.txt", text="conteúdo")
        self._write("grande.bin", mib=8)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self.assertIsNone(self.svc._load_state()["last_restore_test_at"])
        result = self.svc.test_restore(password=PASSWORD)
        self.assertIn("Aprovado", self.svc._load_state()["last_restore_test_result"])
        self.assertEqual(result["files_verified"], 1, "o arquivo grande não é restaurado")

        name = str(self.docs / "relatório [final] *.txt")
        self._write("relatório f qualquer.txt", text="outro")
        out = self.root / "saida"
        self.svc.restore_files(
            snapshot_id=self._ids()[-1], paths=[name], destination_dir=out, password=PASSWORD
        )
        self.assertEqual([p.name for p in out.rglob("*") if p.is_file()], ["relatório [final] *.txt"])

    def test_wrong_password_and_occupied_folder_are_explained(self) -> None:
        self._write("a.txt", text="oi")
        self.svc.init_repository(password=PASSWORD)
        with self.assertRaises(WrongPassword):
            self.svc.backup_now(password="errada")
        busy = self.disk / "ocupada"
        busy.mkdir()
        (busy / "x").write_text("x")
        self.svc.configure(repo_path=str(busy))
        with self.assertRaises(BackupError):
            self.svc.init_repository(password=PASSWORD)

    def test_repository_inside_source_folder_is_not_copied_into_itself(self) -> None:
        self._write("a.bin", mib=2)
        inside = self.docs / "minhas copias"
        self.svc.configure(repo_path=str(inside))
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        size = folder_size(inside)
        self.svc.backup_now(password=PASSWORD)
        self.assertLess(folder_size(inside) - size, 0.1 * MIB)

    def _as_host(self, name: str):
        return mock.patch.object(restic_repo.socket, "gethostname", return_value=name)

    def _names(self, snapshot_id: str) -> set[str]:
        return {Path(p).name for p in self.svc.list_snapshot_files(snapshot_id, password=PASSWORD)}

    def test_linked_folder_is_copied_with_its_content(self) -> None:
        real = self.root / "outro disco" / "Documentos"
        real.mkdir(parents=True)
        (real / "carta.txt").write_text("oi", encoding="utf-8")
        link = self.root / "home" / "Link"
        link.symlink_to(real)
        self.svc.configure(include_paths=[str(link)])
        self.svc.init_repository(password=PASSWORD)
        self.assertEqual(self.svc.backup_now(password=PASSWORD)["files"], 1)
        self.assertEqual(self._names(self._ids()[0]), {"carta.txt"})

    def test_estimate_when_everything_is_already_stored(self) -> None:
        # Saída real do restic 0.16 sem nada novo: bytes vêm com espaços a mais antes de "stored"
        self.svc.init_repository(password=PASSWORD)
        self._write("a.txt", text="a")
        output = (
            "Would add to the repository: 0 B   (0 B   stored)\n\nprocessed 1 files, 1.000 MiB in 0:00\n"
        )
        original = restic_repo.ResticRepository.run

        def _run(repo, command, *args, **kwargs):
            if "--dry-run" in args:
                return CommandResult((command,), 0, output, "")
            return original(repo, command, *args, **kwargs)

        with mock.patch.object(restic_repo.ResticRepository, "run", _run):
            estimate = self.svc.estimate_backup(password=PASSWORD)
        self.assertEqual((estimate["files"], estimate["added_bytes"], estimate["source_bytes"]), (1, 0, MIB))

    def test_nothing_to_copy_is_not_a_backup(self) -> None:
        self.svc.init_repository(password=PASSWORD)
        with self.assertRaises(BackupError):
            self.svc.backup_now(password=PASSWORD)
        self.assertIsNone(self.svc._load_state()["last_backup_at"])

    def test_incomplete_copies_do_not_expel_the_last_complete_one(self) -> None:
        self._write("a.txt", text="a")
        photos = self.root / "home" / "Fotos"
        photos.mkdir()
        (photos / "f.jpg").write_bytes(os.urandom(MIB))
        self.svc.configure(include_paths=[str(self.docs), str(photos)], retention="minimal")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        complete = self._ids()[0]
        shutil.rmtree(photos)
        for index in range(3):
            self._write("a.txt", text=f"versão {index}")
            result = self.svc.backup_now(password=PASSWORD)
            self.assertTrue(result["partial"])
            self.assertEqual(result["missing"], [str(photos)])
        self.assertIn(complete, self._ids())
        self.assertEqual(len(self._ids()), 3)
        # Nem mesmo a falta de espaço apaga a única cópia com as fotos
        self._write("grande.bin", mib=3)
        self._limit(folder_size(self.repo) + MIB)
        with self.assertRaises(SpaceLimitReached):
            self.svc.backup_now(password=PASSWORD)
        self.assertIn("f.jpg", self._names(complete))

    def test_empty_mount_point_counts_as_missing_folder(self) -> None:
        self._write("a.txt", text="a")
        photos = self.root / "home" / "Fotos"
        photos.mkdir()
        self.svc.configure(include_paths=[str(self.docs), str(photos)])
        self.assertEqual(self.svc.missing_sources(), [], "pasta vazia comum não é problema")
        self.svc._update_state(source_mounts={str(photos): "/media/x/FOTOS"})
        self.assertEqual(self.svc.missing_sources(), [str(photos)])
        (photos / "nova.jpg").write_bytes(b"x")
        self.assertEqual(self.svc.missing_sources(), [])

    def test_copies_from_another_computer_are_untouched(self) -> None:
        self.svc.configure(retention="minimal")
        self.svc.init_repository(password=PASSWORD)
        with self._as_host("notebook"), mock.patch.object(restic_repo.ResticRepository, "expired", return_value=[]):
            for index in range(3):
                self._write("n.bin", mib=2)
                self.svc.backup_now(password=PASSWORD)
        theirs = self._ids()
        for index in range(3):
            self._write("n.bin", mib=2)
            self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self._ids()[:3], theirs)
        self.assertEqual(len(self._ids()), 5)
        self.assertEqual([s.ours for s in self.svc.list_snapshots(password=PASSWORD)], [False] * 3 + [True] * 2)
        self._write("n.bin", mib=9)
        self._limit(folder_size(self.repo) + MIB)
        with self.assertRaises(SpaceLimitReached):
            self.svc.backup_now(password=PASSWORD)
        self.assertEqual(len(self._ids()), 5, "apagar as nossas não bastaria: nada é apagado")

    def test_copies_are_ordered_by_instant_not_by_text(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        repo = self.svc._repository(PASSWORD)
        for zone, when in (("Asia/Tokyo", "2026-01-02 08:00:00"), ("America/Sao_Paulo", "2026-01-01 21:00:00")):
            env = {**repo._env, "TZ": zone}
            subprocess.run(
                ["restic", "backup", "-q", "--no-cache", "--time", when, "--tag", "nodusguard", str(self.docs)],
                env=env,
                check=True,
            )
        self.assertIn("-03:00", self.svc.list_snapshots(password=PASSWORD)[-1].created_at)

    def test_app_closed_during_backup_leaves_nothing_behind(self) -> None:
        self._write("a.bin", mib=1)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self._write("grande.bin", mib=300)
        repo = self.svc._repository(PASSWORD)
        proc = subprocess.Popen(
            ["restic", "backup", "--no-cache", "--json", str(self.docs)], env=repo._env, stdout=subprocess.DEVNULL
        )
        deadline = time.monotonic() + 30
        while folder_size(self.repo) < 40 * MIB and time.monotonic() < deadline:
            time.sleep(0.01)
        proc.kill()
        proc.wait()
        self.svc._update_state(writing=True)  # como fica no disco se o aplicativo morre junto
        self.assertTrue(list((self.repo / "locks").iterdir()))
        (self.docs / "grande.bin").unlink()
        self.svc.backup_now(password=PASSWORD)
        self.assertLess(folder_size(self.repo), 2 * MIB)
        self.assertFalse(list((self.repo / "locks").iterdir()))

    def test_state_from_older_version_gets_safe_defaults(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        self.svc._save_state({"enabled": True, "repo_path": str(self.repo), "repo_type": "local",
                              "include_paths": [str(self.docs)], "schedule_days": 7})
        self.assertEqual(self.svc._limit_bytes(), 20 * 1024**3)
        self.svc.backup_now(password=PASSWORD)

    def test_destination_lost_midway_is_not_a_success(self) -> None:
        self._write("grande.bin", mib=300)
        self.svc.init_repository(password=PASSWORD)
        original = restic_repo.ResticRepository.run

        def _unplug(repo, command, *args, **kwargs):
            if command == "backup" and "--dry-run" not in args:
                threading.Timer(0.3, lambda: os.rename(self.repo, self.root / "levado")).start()
            return original(repo, command, *args, **kwargs)

        with (
            mock.patch.object(restic_repo.ResticRepository, "run", _unplug),
            mock.patch.object(restic_repo, "_WATCH_SECONDS", 0.05),
            self.assertRaises(DestinationUnavailable),
        ):
            self.svc.backup_now(password=PASSWORD)
        self.assertIsNone(self.svc._load_state()["last_backup_at"])

    def test_cancelling_while_making_room_stops_deleting(self) -> None:
        self.svc.configure(retention="long")
        self.svc.init_repository(password=PASSWORD)
        with mock.patch.object(restic_repo.ResticRepository, "expired", return_value=[]):
            for index in range(4):
                self._write("a.bin", mib=2)
                self.svc.backup_now(password=PASSWORD)
        self._write("a.bin", mib=5)
        self._limit(int(7.5 * MIB))
        cancel = threading.Event()
        original = restic_repo.ResticRepository.delete

        def _cancel_after_first(repo, snapshot_id):
            original(repo, snapshot_id)
            cancel.set()

        with mock.patch.object(restic_repo.ResticRepository, "delete", _cancel_after_first):
            with self.assertRaises(BackupError):
                self.svc.backup_now(password=PASSWORD, cancel_event=cancel)
        self.assertEqual(len(self._ids()), 3)

    def test_environment_and_url_never_leak_or_replace_the_password(self) -> None:
        self._write("a.txt", text="a")
        other = self.root / "outra senha"
        other.write_text("não é esta", encoding="utf-8")
        with mock.patch.dict(os.environ, {"RESTIC_PASSWORD_FILE": str(other), "RESTIC_REPOSITORY_FILE": str(other)}):
            self.svc.init_repository(password=PASSWORD)
        self.svc._repository(PASSWORD).open()
        calls: list[list[str]] = []
        self.svc.runner = mock.Mock(
            which=lambda name: name,
            run=lambda argv, **_kw: calls.append(argv) or CommandResult(tuple(argv), 1, "", "falhou"),
        )
        self.svc.configure(repo_path="rest:http://ana:s3nha@servidor/copias")
        with self.assertRaises(BackupError):
            self.svc.backup_now(password=PASSWORD)
        self.assertNotIn("s3nha", str(calls))
        history = str([e.to_dict() for e in self.svc.history_store.query(module_id="recovery", limit=20)])
        self.assertNotIn("s3nha", history)
        self.assertIn("ana:***@servidor", history)

    def test_clock_that_was_ahead_does_not_suspend_backups(self) -> None:
        future = (datetime.now().astimezone() + timedelta(days=400)).isoformat()
        self.svc._update_state(last_backup_at=future)
        self.assertTrue(self.svc.is_backup_overdue())

    def test_settings_changed_during_backup_are_kept(self) -> None:
        self._write("a.txt", text="oi")
        self.svc.init_repository(password=PASSWORD)
        original = restic_repo.ResticRepository.backup

        def _change_meanwhile(repo, *args, **kwargs):
            self.svc.configure(limit_gb=77)
            return original(repo, *args, **kwargs)

        with mock.patch.object(restic_repo.ResticRepository, "backup", _change_meanwhile):
            self.svc.backup_now(password=PASSWORD)
        state = self.svc._load_state()
        self.assertEqual(state["limit_gb"], 77)
        self.assertIsNotNone(state["last_backup_at"])
        self.assertLess(time.time() - datetime.fromisoformat(state["last_backup_at"]).timestamp(), 60)


class BackupRulesTests(unittest.TestCase):
    def test_allowance_and_arguments(self) -> None:
        self.assertEqual(space_allowance(10, 100, 30), 20)
        self.assertEqual(space_allowance(10, 5, 30), 5)
        self.assertEqual(space_allowance(40, 100, 30), 0)
        self.assertIsNone(space_allowance(10, None, None))
        args = SourceSelection(["-rf"], skip_rebuildable=False, max_file_bytes=5).arguments()
        self.assertEqual(args[-2:], ["--", "-rf"])
        self.assertIn("--exclude-larger-than=5", args)
        self.assertNotIn("--exclude=node_modules", args)
        self.assertEqual(literal_pattern("a[1]*?\\"), "a\\[1\\]\\*\\?\\\\")


if __name__ == "__main__":
    unittest.main()
