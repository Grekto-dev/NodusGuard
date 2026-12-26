"""Arquivos, nomes e estados preparados para enganar a verificação. Nada aqui é malware.

A "ameaça" é um texto inofensivo reconhecido por uma base de assinaturas criada pelo próprio teste.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from mintsec.auth import CallerAuthorizer
from mintsec.config import ConfigStore
from mintsec.contracts import atomic_write_json, load_manifests, read_json_safe, unreadable_copy
from mintsec.history import HistoryStore
from mintsec.pending import PendingStore
from mintsec.runner import CommandResult, SubprocessRunner
from mintsec.services import antimalware
from mintsec.services.antimalware import AntimalwareService
from mintsec.zip_check import has_unread_members

_BAIT = b"arquivo inofensivo marcado pela base de teste\n" * 4


class _OwnDatabaseRunner(SubprocessRunner):
    """O clamscan real, com a base do teste no lugar da oficial."""

    def __init__(self, database: Path) -> None:
        super().__init__()
        self._database = database

    def run(self, argv, **kwargs):
        if argv[0].endswith("clamscan") and any(arg.startswith("--file-list") for arg in argv):
            argv = [argv[0], f"--database={self._database}", *argv[1:]]
        return super().run(argv, **kwargs)


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="mintsec-hostil-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = self.root / "Downloads"
        self.files.mkdir()
        self.base = self.root / "teste.hdb"
        self.base.write_text(f"{hashlib.md5(_BAIT).hexdigest()}:{len(_BAIT)}:Teste.Isca\n")
        self.pending = PendingStore(self.root / "pending.json")
        self.svc = AntimalwareService(
            manifest=load_manifests()["antimalware"],
            config_store=ConfigStore(self.root / "settings.json"),
            pending_store=self.pending,
            history_store=HistoryStore(self.root / "history.db"),
            runner=_OwnDatabaseRunner(self.base),
            authorizer=CallerAuthorizer(test_decision=True),
            data_dir=self.root / "data",
        )

    def _scan(self, *paths: Path, scope: str = "custom", **kwargs):
        return self.svc.run_scan(scope=scope, paths=[str(p) for p in paths or (self.files,)], **kwargs)


@unittest.skipUnless(shutil.which("clamscan"), "requer clamscan")
class ArchiveTests(_Case):
    def _zip(self, name: str, build, **kwargs) -> Path:
        path = self.files / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, **kwargs) as archive:
            build(archive)
        return path

    def test_archive_not_fully_read_is_never_clean(self) -> None:
        def _zip64(archive: zipfile.ZipFile) -> None:
            with archive.open("isca", "w", force_zip64=True) as member:
                member.write(_BAIT)

        nested = _BAIT
        for level in range(20):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("isca" if level == 0 else f"{level}.zip", nested)
            nested = buffer.getvalue()
        deep = self.files / "aninhado.zip"
        deep.write_bytes(nested)
        many = self._zip(
            "muitos.zip",
            lambda a: ([a.writestr(f"{i}.txt", str(i)) for i in range(10_001)], a.writestr("isca", _BAIT)),
        )
        for path in (deep, many, self._zip("zip64.zip", _zip64)):
            with self.subTest(path.name):
                result = self._scan(path, scope="download")
                self.assertEqual(result.detections, [], "não ler não é o mesmo que encontrar uma ameaça")
                self.assertTrue(result.incomplete)
                self.assertEqual([item["path"] for item in result.unverified_items], [str(path)])
        self.assertEqual(self.pending.list_open(), [])

    def test_ordinary_archives_stay_clean_or_detected(self) -> None:
        clean = self._zip("limpo.zip", lambda a: [a.writestr(f"{i}.txt", "texto") for i in range(50)])
        bad = self._zip("isca.zip", lambda a: a.writestr("isca", _BAIT))
        self.assertFalse(self._scan(clean).incomplete)
        self.assertEqual([f.detection_name for f in self._scan(bad).detections], ["Teste.Isca.UNOFFICIAL"])

    def test_zip_formats_the_engine_ignores(self) -> None:
        lzma = self.files / "lzma.zip"
        with zipfile.ZipFile(lzma, "w", zipfile.ZIP_LZMA) as archive:
            archive.writestr("a", "texto")
        self.assertTrue(has_unread_members(str(lzma)))
        for name, data in (("vazio.zip", b""), ("curto.zip", b"PK\x03\x04"), ("mentira.zip", b"PK\x03\x04" + b"\xff" * 90)):
            path = self.files / name
            path.write_bytes(data)
            self.assertFalse(has_unread_members(str(path)), name)

    def test_removed_disk_is_not_clean(self) -> None:
        for index in range(30):
            (self.files / f"{index}.txt").write_text("texto")
        gone = self.root / "ejetado"
        real_run = self.svc.runner.run

        def _eject(argv, **kwargs):
            if gone.exists() or not any(arg.startswith("--file-list") for arg in argv):
                return real_run(argv, **kwargs)
            self.files.rename(gone)
            return real_run(argv, **kwargs)

        with mock.patch.object(self.svc.runner, "run", _eject):
            result = self._scan()
        self.assertTrue(result.incomplete)
        self.assertTrue(self._scan().incomplete, "já removido ao começar")
        self.assertFalse(self._scan(self.files / "x.part", scope="download").incomplete, "download apagado é rotina")


class ManyDetectionsTests(_Case):
    def _fake(self, count: int):
        """Resposta do clamscan com muitas detecções, sem precisar de milhares de leituras."""

        def _run(argv, on_line=None, **_kwargs):
            listing = next((a.partition("=")[2] for a in argv if a.startswith("--file-list=")), None)
            if listing:
                for line in Path(listing).read_text(encoding="utf-8", errors="surrogateescape").splitlines():
                    on_line(f"{line}: Teste FOUND")
            return CommandResult(tuple(argv), 1, "", "")

        for index in range(count):
            (self.files / f"{index}.bin").write_text("x")
        return mock.patch.multiple(self.svc.runner, run=_run, which=lambda name: f"/usr/bin/{name}")

    def test_thousands_of_detections_are_counted_and_stay_light(self) -> None:
        with self._fake(1500), mock.patch.object(
            self.pending, "_save_all", side_effect=self.pending._save_all, autospec=False
        ) as saved:
            result = self._scan()
        self.assertEqual((len(result.detections), result.detections_count), (200, 1500))
        self.assertEqual(saved.call_count, 1, "uma gravação só")
        self.assertEqual(self.pending.count_open(), 200)

    def test_result_reaches_the_screen_without_room_to_save(self) -> None:
        with self._fake(3), mock.patch.object(self.pending, "_save_all", side_effect=OSError(28, "sem espaço")):
            self.assertEqual(len(self._scan().detections), 3)


class StateTests(_Case):
    def test_what_is_written_can_always_be_read(self) -> None:
        path = self.root / "x.json"
        atomic_write_json(path, {"a": 1})
        with self.assertRaises(ValueError):
            atomic_write_json(path, {"a": "x" * (17 * 1024**2)})
        self.assertEqual(read_json_safe(path, {}), {"a": 1})

    def test_unreadable_state_is_set_aside(self) -> None:
        for content in ("{", "[1]", "[" * 200_000, "x" * (17 * 1024**2)):
            path = self.root / "pending.json"
            path.write_text(content)
            self.assertEqual(self.pending.list_open(), [])
            self.assertTrue(unreadable_copy(path).exists())
            self.pending.create(kind="k", module_id="m", title="t", summary="s", evidence="e")
            self.assertEqual(self.pending.count_open(), 1)
            path.unlink()
            unreadable_copy(path).unlink()
        (self.root / "pending.json").write_text(json.dumps({"items": [{"kind": 1}, 7, None]}))
        self.assertEqual(self.pending.list_open(), [])

    def test_a_damaged_field_does_not_stop_scans(self) -> None:
        for field, value in (
            ("limits", "x"), ("limits", {"max_filesize": "1M --exclude=.*"}), ("exclusions", None),
            ("exclusions", [7]), ("last_scan", "x"), ("monitored_folders", 3),
        ):  # fmt: skip
            with self.subTest(field=field, value=value):
                atomic_write_json(self.svc.state_path, {"enabled": True, field: value})
                state = self.svc._load_state()
                self.assertTrue(state["enabled"])
                self.assertEqual(state["limits"], antimalware.DEFAULT_SCAN_LIMITS)
                self.assertEqual((state["exclusions"], state["monitored_folders"], state["last_scan"]), ([], [], None))
                self.svc.query_status()

    def test_corrupted_history_starts_over(self) -> None:
        path = self.root / "h.db"
        path.write_bytes(b"isto nao e um banco" * 500)
        store = HistoryStore(path)
        self.assertIsNotNone(store.record(module_id="m", action="a", reason="r", confirmation_state="confirmed"))
        self.assertEqual(len(store.query()), 1)
        self.assertTrue(unreadable_copy(path).exists())

    def test_busy_history_never_stops_the_app(self) -> None:
        store = HistoryStore(self.root / "h.db")
        with mock.patch.object(store, "_insert", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertIsNone(store.record(module_id="m", action="a", reason="r", confirmation_state="confirmed"))
        self.assertFalse(unreadable_copy(store.path).exists(), "ocupado não é corrompido")


class QuarantineTests(_Case):
    def _detected(self) -> tuple[Path, str]:
        folder = self.files / "pacote"
        folder.mkdir()
        path = folder / "chave"
        path.write_bytes(_BAIT)
        decision = self.pending.create(
            kind="quarantine_detection",
            module_id="antimalware",
            app_name="chave",
            title="t",
            summary="s",
            evidence="e",
            affected_paths=[str(path)],
            metadata={"identity": {str(path): antimalware._file_identity(path)}},
        )
        return path, decision.pending_id

    def test_only_the_detected_file_is_taken(self) -> None:
        path, pending_id = self._detected()
        personal = self.root / "ssh"
        personal.mkdir()
        (personal / "chave").write_text("arquivo pessoal")
        path.parent.rename(self.files / "antes")
        path.parent.symlink_to(personal)
        with self.assertRaisesRegex(PermissionError, "mudou desde a detecção"):
            self.svc.quarantine_file(path, detection_name="x", confirmed=True, pending_id=pending_id)
        self.assertEqual((personal / "chave").read_text(), "arquivo pessoal")
        path.parent.unlink()
        (self.files / "antes").rename(path.parent)
        self.svc.quarantine_file(path, detection_name="x", confirmed=True, pending_id=pending_id)
        self.assertFalse(path.exists())

    def test_a_link_put_in_place_at_the_last_moment_is_refused(self) -> None:
        path, _pending = self._detected()
        personal = self.root / "pessoal"
        personal.write_text("x")
        mode = personal.stat().st_mode

        def _swap(source: Path) -> str:
            Path(source).unlink()
            Path(source).symlink_to(personal)
            return "0" * 64

        with mock.patch.object(antimalware, "sha256_file", _swap), self.assertRaises(OSError):
            self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        self.assertEqual((personal.stat().st_mode, personal.read_text()), (mode, "x"))
        self.assertEqual(self.svc.list_quarantine(), [])

    def test_failing_to_register_puts_the_file_back(self) -> None:
        path, _pending = self._detected()
        with mock.patch.object(self.svc, "_save_quarantine_index", side_effect=OSError(28, "sem espaço")):
            with self.assertRaises(OSError):
                self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        self.assertEqual(path.read_bytes(), _BAIT)
        self.assertEqual(list(self.svc.quarantine_dir.glob("*.quar")), [])

    def test_damaged_index_keeps_the_quarantined_files(self) -> None:
        path, _pending = self._detected()
        item = self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        index = self.svc.quarantine_index_path
        index.write_text(index.read_text()[:-20])
        listed = self.svc.list_quarantine()
        self.assertEqual([i.item_id for i in listed], [item.item_id])
        self.assertEqual(len(self.svc.list_quarantine()), 1)
        out = self.svc.restore_quarantined(item.item_id, destination_path=self.root / "volta")
        self.assertEqual(out.read_bytes(), _BAIT)

    def test_other_names_of_the_file_are_reported_and_left_untouched(self) -> None:
        path, pending_id = self._detected()
        other, copy = self.files / "outro-nome", self.files / "copia"
        os.link(path, other)
        copy.write_bytes(_BAIT)
        mode = other.stat().st_mode
        self.assertEqual(self.svc.count_other_names([path, copy]), 1)
        self.assertEqual(self.svc.count_other_names([path, other]), 0, "os dois serão levados")
        item = self.svc.quarantine_file(path, detection_name="x", confirmed=True, pending_id=pending_id)
        self.assertFalse(path.exists())
        self.assertEqual((other.stat().st_mode, other.stat().st_nlink, other.read_bytes()), (mode, 1, _BAIT))
        self.assertEqual(self.svc.restore_quarantined(item.item_id).read_bytes(), _BAIT)
        self.assertEqual(other.stat().st_mode, mode)

    def test_other_names_survive_a_failure_to_copy(self) -> None:
        path, _pending = self._detected()
        os.link(path, self.files / "outro-nome")
        with mock.patch.object(antimalware.shutil, "copyfile", side_effect=OSError(28, "sem espaço")):
            with self.assertRaises(OSError):
                self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        self.assertEqual((path.read_bytes(), self.svc.list_quarantine()), (_BAIT, []))

    def test_restoring_never_follows_a_folder_that_became_a_link(self) -> None:
        path, _pending = self._detected()
        folder = path.parent
        deep = folder / "a" / "b"
        deep.mkdir(parents=True)
        target = deep / "arquivo"
        target.write_bytes(_BAIT)
        item = self.svc.quarantine_file(target, detection_name="x", confirmed=True)
        private = self.root / "privado"
        (private / "b").mkdir(parents=True)
        deep.rmdir()
        (folder / "a").rmdir()
        (folder / "a").symlink_to(private)
        for chosen in (None, item.original_path):
            with self.assertRaisesRegex(PermissionError, "virou um atalho"):
                self.svc.restore_quarantined(item.item_id, destination_path=chosen)
        self.assertEqual(list((private / "b").iterdir()), [])
        out = self.svc.restore_quarantined(item.item_id, destination_path=self.root / "volta")
        self.assertEqual(out.read_bytes(), _BAIT)

    def test_items_from_older_versions_still_restore_through_a_link(self) -> None:
        path, _pending = self._detected()
        shortcut = self.root / "Documentos"
        shortcut.symlink_to(path.parent.parent)
        item = self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        index = json.loads(self.svc.quarantine_index_path.read_text())
        old = index["items"][0]
        del old["has_real_path"]
        old["original_path"] = str(shortcut / path.parent.name / path.name)
        self.svc.quarantine_index_path.write_text(json.dumps(index))
        self.svc.restore_quarantined(item.item_id)
        self.assertEqual(path.read_bytes(), _BAIT)

    def test_a_folder_that_was_already_a_link_still_restores(self) -> None:
        path, _pending = self._detected()
        shortcut = self.root / "atalho"
        shortcut.symlink_to(path.parent)
        self.assertEqual(self.svc.count_other_names([path, shortcut / path.name]), 0)
        os.link(path, self.root / "outro")
        self.assertEqual(self.svc.count_other_names([path, shortcut / path.name]), 1, "o mesmo nome, por dois caminhos")
        item = self.svc.quarantine_file(shortcut / path.name, detection_name="x", confirmed=True)
        self.assertEqual(self.svc.restore_quarantined(item.item_id), path.resolve())

    def test_restoring_over_a_folder_is_refused(self) -> None:
        path, _pending = self._detected()
        item = self.svc.quarantine_file(path, detection_name="x", confirmed=True)
        path.mkdir()
        mode = path.stat().st_mode
        with self.assertRaises(IsADirectoryError):
            self.svc.restore_quarantined(item.item_id, collision_policy="overwrite")
        self.assertEqual((path.stat().st_mode, len(self.svc.list_quarantine())), (mode, 1))


class PendingThreadTests(_Case):
    def test_many_threads_never_lose_an_item(self) -> None:
        def _add(number: int) -> None:
            for index in range(10):
                self.pending.create(kind="k", module_id="m", title=f"{number}-{index}", summary="", evidence="")

        threads = [threading.Thread(target=_add, args=(n,)) for n in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.pending.count_open(), 50)
        self.assertEqual(os.stat(self.pending.path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
