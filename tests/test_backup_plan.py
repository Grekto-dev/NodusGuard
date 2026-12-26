"""Personalização das cópias: o que entra, o que fica de fora, regras de cópias antigas e etiquetas."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
from test_backup_space import MIB, PASSWORD, BackupCase  # noqa: E402

from mintsec.backup_plan import (
    PLAN_DEFAULTS,
    PathChoice,
    SourceSelection,
    analyze_usage,
    clean_pattern,
    disk_choice,
    mounts_inside,
    on_battery,
    preset_paths,
    recommended_limit_gb,
    tree_bytes,
)
from mintsec.restic_repo import (
    BackupCancelled,
    BackupError,
    DestinationDamaged,
    DestinationUnavailable,
    ResticRepository,
    SpaceLimitReached,
    SuspiciousChanges,
    WrongPassword,
    folder_size,
    is_disk_full,
    is_from_the_future,
    public_name,
)
from mintsec.runner import CommandResult
from mintsec.services.recovery import _include_batches

_CACHE_TAG = "Signature: 8a477f597d28d172789f06886806bc55\n"


def _noise(size: int) -> bytes:
    """Bytes aleatórios que nunca começam, por acaso, como um arquivo conhecido (1 em 1.800 começaria)."""
    return b"\x01" + os.urandom(size - 1)


def _children(folder: str) -> list[str]:
    return [entry.path for entry in os.scandir(folder)]


class PathChoiceTests(unittest.TestCase):
    TREE = {
        "/h": ["/h/docs", "/h/fotos", "/h/x"],
        "/h/docs": ["/h/docs/a", "/h/docs/b", "/h/docs/sub"],
        "/h/docs/sub": ["/h/docs/sub/1", "/h/docs/sub/2"],
    }

    def _list(self, folder: str) -> list[str]:
        return self.TREE[folder]

    def test_excluding_and_including_again(self) -> None:
        choice = PathChoice(["/h", "/h/docs"])
        self.assertEqual(choice.roots, {"/h"}, "pasta dentro de outra seria redundante")
        choice.leave_out("/h/docs", self._list)
        self.assertEqual([choice.state(p) for p in ("/h", "/h/docs/a", "/h/fotos")], ["some", "none", "all"])
        choice.include("/h/docs/sub/1", self._list)
        self.assertEqual(choice.excluded, {"/h/docs/a", "/h/docs/b", "/h/docs/sub/2"})
        self.assertEqual([choice.state(p) for p in ("/h/docs/sub/1", "/h/docs/sub", "/h/docs/a")], ["all", "some", "none"])
        choice.include("/h/docs", self._list)
        self.assertEqual((choice.excluded, choice.state("/h")), (set(), "all"))

    def test_similar_names_are_not_inside_each_other(self) -> None:
        choice = PathChoice(["/h/doc"], ["/h/docs/a"])
        self.assertEqual((choice.state("/h/docs"), choice.excluded), ("none", set()))

    def test_splitting_never_needs_exclusions(self) -> None:
        choice = PathChoice(["/h"], splits=True)
        choice.leave_out("/h/docs/sub/1", self._list)
        self.assertEqual(choice.roots, {"/h/fotos", "/h/x", "/h/docs/a", "/h/docs/b", "/h/docs/sub/2"})
        self.assertFalse(choice.excluded)


    def test_links_need_their_own_mark(self) -> None:
        links = {"/h/docs", "/h/x"}
        choice = PathChoice(["/h/docs"], is_link=links.__contains__, linked=["/h/docs"])
        self.assertEqual(choice.state("/h"), "some")
        choice.include("/h", self._list)
        self.assertEqual(choice.roots, {"/h", "/h/docs"}, "marcar a pasta de cima não pode tirar a do link")
        self.assertEqual([choice.state(p) for p in ("/h/docs/a", "/h/fotos", "/h/x")], ["all", "all", "none"])
        choice.include("/h/x", self._list)
        self.assertEqual(choice.state("/h/x"), "all")
        choice.leave_out("/h/docs", self._list)
        self.assertEqual(choice.state("/h/docs"), "none")
        again = PathChoice(choice.roots, choice.excluded, is_link=links.__contains__)
        self.assertEqual((again.roots, again.excluded), (choice.roots, choice.excluded))

    def test_thousands_of_exclusions_stay_fast(self) -> None:
        names = [f"/h/{index}" for index in range(20_000)]
        choice = PathChoice(["/h"], names[1:])
        started = time.monotonic()
        self.assertEqual([choice.state(name) for name in names].count("all"), 1)
        choice.include(names[5], lambda _folder: names)
        self.assertLess(time.monotonic() - started, 2.0)


class PlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_name_rules_accept_only_names(self) -> None:
        self.assertEqual(clean_pattern("  *.psd "), "*.psd")
        for bad in ("", "a/b", "*", "**", "*.*", "a\nb", "?"):
            with self.subTest(bad), self.assertRaises(ValueError):
                clean_pattern(bad)

    def test_recommended_limit_fits_the_next_backup_and_the_disk(self) -> None:
        gib = 1024**3
        self.assertEqual(recommended_limit_gb(5 * gib, 500 * gib), 20)
        self.assertEqual(recommended_limit_gb(40 * gib, 500 * gib), 100)
        self.assertEqual(recommended_limit_gb(40 * gib, 60 * gib), 44, "a primeira cópia precisa caber")
        self.assertEqual(recommended_limit_gb(40 * gib, 30 * gib), 30)
        self.assertEqual(recommended_limit_gb(5 * gib, 500 * gib, needed_bytes=70 * gib), 100, "o que já existe cabe")
        self.assertEqual(recommended_limit_gb(5 * gib, gib // 2), 1)
        self.assertEqual(recommended_limit_gb(2000 * gib, None), 3000)

    def test_only_the_laptop_battery_counts(self) -> None:
        for name, values in {
            "AC": {"type": "Mains", "online": "0"},
            "mouse": {"type": "Battery", "scope": "Device", "status": "Discharging"},
        }.items():
            (self.root / name).mkdir()
            for key, value in values.items():
                (self.root / name / key).write_text(value + "\n")
        self.assertFalse(on_battery(self.root))
        (self.root / "BAT0").mkdir()
        (self.root / "BAT0" / "type").write_text("Battery\n")
        (self.root / "BAT0" / "status").write_text("Discharging\n")
        self.assertTrue(on_battery(self.root))
        self.assertFalse(on_battery(self.root / "nao-existe"))

    def test_disks_mounted_inside_the_chosen_folders(self) -> None:
        info = self.root / "mountinfo"
        lines = [f"36 35 98:0 / {point} rw - ext4 /dev/x rw" for point in (
            "/", "/h/docs", r"/h/docs/disco\040novo", "/h/docs/fora/x", "/h/docs2", "/outro")]
        info.write_text("\n".join(lines))
        self.assertEqual(mounts_inside(["/h/docs"], ["/h/docs/fora"], mountinfo=info), ["/h/docs/disco novo"])

    def test_presets_list_only_existing_folders(self) -> None:
        for name in (".ssh", ".config", "Documents"):
            (self.root / name).mkdir()
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.root / "vazio")}):
            found = preset_paths(self.root)
        self.assertEqual(set(found), {"documents", "keys", "programs"})

    def test_folder_size_ignores_links_and_can_be_cancelled(self) -> None:
        (self.root / "a").mkdir()
        (self.root / "a" / "f").write_bytes(b"x" * 100)
        (self.root / "laco").symlink_to(self.root)
        self.assertEqual(tree_bytes(str(self.root), threading.Event()), 100)
        stopped = threading.Event()
        stopped.set()
        self.assertIsNone(tree_bytes(str(self.root), stopped))


@unittest.skipUnless(shutil.which("restic"), "restic ausente")
class DamagedDestinationTests(BackupCase):
    """O destino estragou por defeito no disco ou por outro programa: nunca dizer que a cópia está boa."""

    def setUp(self) -> None:
        super().setUp()
        for index in range(4):
            self._write(f"foto{index}.bin", mib=2)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)

    def _largest_pack(self) -> Path:
        return max((p for p in (self.repo / "data").rglob("*") if p.is_file()), key=lambda p: p.stat().st_size)

    def _assert_refused(self) -> None:
        before = {p: p.stat().st_mtime_ns for p in self.repo.rglob("*") if p.is_file() and "locks" not in p.parts}
        self._write("novo.txt", text="novo")
        with self.assertRaisesRegex(DestinationDamaged, "está danificado") as caught:
            self.svc.backup_now(password=PASSWORD)
        self.assertNotRegex(str(caught.exception), r"\.(s|go):\d+$", "o motivo precisa fazer sentido")
        after = {p: p.stat().st_mtime_ns for p in self.repo.rglob("*") if p.is_file() and "locks" not in p.parts}
        self.assertEqual(after, before, "nada é gravado nem apagado")

    def test_a_missing_file_stops_the_copy(self) -> None:
        self._largest_pack().unlink()
        self._assert_refused()

    def test_a_single_wrong_byte_stops_the_copy(self) -> None:
        pack = self._largest_pack()
        data = bytearray(pack.read_bytes())
        data[len(data) // 2] ^= 1
        pack.chmod(0o600)
        pack.write_bytes(data)
        self._assert_refused()
        with self.assertRaisesRegex(BackupError, "Falha na verificação"):
            self.svc.test_restore(password=PASSWORD)

    def test_a_missing_index_stops_the_copy(self) -> None:
        for path in (self.repo / "index").iterdir():
            path.unlink()
        self._assert_refused()

    def test_unreadable_copies_are_not_shown_as_none(self) -> None:
        for path in (self.repo / "snapshots").iterdir():
            path.chmod(0o600)
            path.write_bytes(path.read_bytes()[:40])
        with self.assertRaises(DestinationDamaged):
            self.svc.list_snapshots(password=PASSWORD)

    def test_a_destination_in_use_by_another_computer_is_not_damaged(self) -> None:
        repo = self.svc._repository(PASSWORD)
        busy = CommandResult((), 11, "", "unable to create lock in backend: repository is already locked by PID 1")
        with mock.patch.object(repo, "run", return_value=busy):
            repo.verify()

    def test_a_failed_check_is_not_called_damage(self) -> None:
        repo = self.svc._repository(PASSWORD)
        cases = (
            ("open /r/locks/1-tmp-2: permission denied", 1, "Falta permissão"),
            ("pack 1: open /r/a: permission denied\nFatal: repository contains errors", 1, "Falta permissão"),
            ("unable to create lock in backend: write /r/locks/1: no space left on device", 1, "está cheio"),
            ("", -15, "não terminou"),
            ("fatal error: runtime: out of memory", 2, "não terminou"),
        )
        for stderr, code, message in cases:
            with self.subTest(message=message, code=code):
                with mock.patch.object(repo, "run", return_value=CommandResult((), code, "", stderr)):
                    with self.assertRaisesRegex(BackupError, message) as caught:
                        repo.verify()
                self.assertNotIsInstance(caught.exception, DestinationDamaged)
        gone = CommandResult((), 1, "", "Fatal: repository contains errors")
        with mock.patch.object(repo, "run", return_value=gone), mock.patch.object(repo, "is_prepared", return_value=False):
            with self.assertRaises(DestinationUnavailable):
                repo.verify()

    def test_a_file_name_is_not_an_error_message(self) -> None:
        name = "/a/no space left on device.txt"
        self.assertFalse(is_disk_full(f"ignoring error for {name}: ciphertext verification failed"))
        self.assertFalse(is_disk_full("ignoring error for /a: xattr.LSet /a user.x: no space left on device"))
        self.assertTrue(is_disk_full("x\nignoring error for /a: write /a: no space left on device\nFatal: There were 1 errors"))

    def test_no_room_to_recover_leaves_the_disk_as_it_was(self) -> None:
        full = CommandResult((), 1, "", "ignoring error for /a: write /x/a: no space left on device\nFatal: There were 1 errors")
        snapshot = self._ids()[0]
        out = self.root / "volta"
        with mock.patch.object(ResticRepository, "run", return_value=full):
            with self.assertRaisesRegex(BackupError, "Não há espaço"):
                self.svc.restore_files(
                    snapshot_id=snapshot, paths=[str(self.docs)], destination_dir=out, password=PASSWORD
                )
        self.assertEqual(list(out.iterdir()), [])


@unittest.skipUnless(shutil.which("restic"), "restic ausente")
class CustomBackupTests(BackupCase):
    def test_copies_dated_in_the_future_do_not_expel_the_real_ones(self) -> None:
        self._write("a.txt", text="a")
        self.svc.configure(retention="minimal")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        real = set(self._ids())
        repo = self.svc._repository(PASSWORD)
        for year in (2090, 2091, 2092):
            repo.run("backup", "--tag", "nodusguard", "--host", repo.host, "--time", f"{year}-01-01 10:00:00", str(self.docs))
        for _round in range(3):
            self.svc.backup_now(password=PASSWORD)
        copies = repo.snapshots()
        dates = [s for s in copies if not is_from_the_future(s)]
        self.assertGreaterEqual(len(dates), 2, "a regra de duas cópias vale para as verdadeiras")
        self.assertLessEqual(len(copies), 5 + 1, "a limpeza continua funcionando")
        self.assertEqual(len(real), 2)

    def _stored(self) -> set[str]:
        latest = self.svc.latest_snapshot(password=PASSWORD).snapshot_id
        prefix = f"{self.docs}/"
        return {p.removeprefix(prefix) for p in self.svc.list_snapshot_files(latest, password=PASSWORD)}

    def test_analysis_and_restic_agree_on_every_rule(self) -> None:
        for name in (
            "carta.txt", "Filme.MP4", "musica.mp3", "Rascunho 1.txt", "a[1].txt", "a1.txt", ".oculto", ".pasta/x",
            "fora/x", "fica/x", "n/node_modules/y", "cachê/dado", "estranho\nnome.txt", "grande.bin", "venv/z", "mp4",
        ):
            self._write(name, text=name)
        self._write("cachê/CACHEDIR.TAG", text=_CACHE_TAG)
        self._write("grande.bin", mib=2)
        self.svc.init_repository(password=PASSWORD)
        for options in (
            {},
            {"exclude_types": ["videos"], "exclude_patterns": ["rascunho*", "a[1].txt"], "skip_hidden": True},
            {"exclude_paths": [str(self.docs / "fora"), str(self.docs / "a[1].txt")], "skip_rebuildable": False},
            {"max_file_mb": 1, "exclude_paths": [str(self.docs / "estranho\nnome.txt")], "exclude_patterns": ["?1.txt"]},
        ):
            with self.subTest(options):
                self.svc.configure(**{**{k: v for k, v in PLAN_DEFAULTS.items() if k != "include_paths"}, **options})
                self.svc.backup_now(password=PASSWORD)
                stored = self._stored()
                report = self.svc.analyze_sources()
                self.assertEqual(report.files, len(stored), sorted(stored))
                self.assertEqual({p.removeprefix(f"{self.docs}/") for p, _s in report.largest_files} - stored, set())
        self.assertNotIn("grande.bin", stored)
        self.assertNotIn("a1.txt", stored)
        self.assertIn("a[1].txt", stored)

    def test_chosen_folder_inside_a_rebuildable_one_is_copied(self) -> None:
        for folder in ("venv/projeto", ".oculta/dados"):
            self._write(f"{folder}/a.txt", text="a")
        self.svc.configure(
            include_paths=[str(self.docs / "venv/projeto"), str(self.docs / ".oculta/dados")], skip_hidden=True
        )
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self._stored(), {"venv/projeto/a.txt", ".oculta/dados/a.txt"})

    def test_analysis_points_to_the_folder_that_matters(self) -> None:
        self._write("a/b/c/pesado.bin", mib=2)
        self._write("leve/x.txt", text="x")
        report = self.svc.analyze_sources()
        self.assertEqual(report.largest_folders[0][0], str(self.docs / "a/b/c"))
        self.assertEqual(report.by_root[str(self.docs)], report.total_bytes)
        self.assertIsNone(analyze_usage(SourceSelection(paths=[str(self.docs)]), cancel_event=mock.Mock(is_set=lambda: True)))

    def _three_copies(self) -> list[str]:
        self.svc.configure(retention="all")
        self.svc.init_repository(password=PASSWORD)
        for index in range(3):
            self._write(f"{index}.bin", mib=1)
            self.svc.backup_now(password=PASSWORD)
            (self.docs / f"{index}.bin").unlink()
            self._write("sempre.txt", text="s")
        return self._ids()

    def test_pinned_copies_survive_every_cleanup(self) -> None:
        first, second, third = self._three_copies()
        self.assertEqual(self.svc.expired_snapshots(password=PASSWORD), [], "manter todas não apaga nada")
        pinned = self.svc.label_snapshot(first, password=PASSWORD, name="Antes, de 100% formatar", pinned=True)
        self.svc.configure(retention="custom", keep={"last": 1})
        self.assertEqual(self.svc.expired_snapshots(password=PASSWORD), [second])
        with self.assertRaises(BackupError):
            self.svc.delete_snapshots([pinned], password=PASSWORD)

        self._write("nova.bin", mib=1)
        self.svc.backup_now(password=PASSWORD)
        copies = self.svc.list_snapshots(password=PASSWORD)
        self.assertEqual([c.pinned for c in copies], [True, False])
        self.assertEqual(copies[0].name, "Antes, de 100% formatar")
        self.assertNotIn(third, self._ids())

        loose = self.svc.label_snapshot(pinned, password=PASSWORD, name="", pinned=False)
        self.assertEqual(self.svc.list_snapshots(password=PASSWORD)[0].name, "")
        self.assertEqual(self.svc.label_snapshot(loose, password=PASSWORD, name=""), loose, "sem mudança, não regrava")

    def test_labelling_the_last_complete_copy_keeps_it_protected(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        # O aplicativo pode fechar logo depois de o restic trocar o identificador
        repo = self.svc._repository(PASSWORD)
        new_id = repo.retag(self._ids()[0], add=["x"], remove=[])
        self.svc.configure(include_paths=[str(self.docs), str(self.root / "sumiu")], retention="minimal")
        for index in range(3):
            self._write("a.txt", text=str(index))
            self.assertTrue(self.svc.backup_now(password=PASSWORD)["partial"])
        self.assertIn(new_id, self._ids())

    def test_sizes_match_what_deleting_gives_back(self) -> None:
        ids = self._three_copies()
        sizes = self.svc.copy_sizes(password=PASSWORD)
        self.assertEqual(list(sizes), ids)
        for size in sizes.values():
            self.assertAlmostEqual(size, MIB, delta=0.1 * MIB)
        together = self.svc.space_freed_by(ids[:2], password=PASSWORD)
        freed = self.svc.delete_snapshots(ids[:2], password=PASSWORD)
        self.assertAlmostEqual(freed, together, delta=0.1 * MIB)
        self.assertEqual(self._ids(), ids[2:])
        self.assertGreaterEqual(self.svc.optimize(password=PASSWORD), 0)
        self.assertEqual(self._ids(), ids[2:])

    def test_stop_instead_of_deleting_when_full(self) -> None:
        ids = self._three_copies()
        self.svc.configure(when_full="stop")
        self._write("nova.bin", mib=2)
        self._limit(folder_size(self.repo) + MIB)
        with self.assertRaises(SpaceLimitReached):
            self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self._ids(), ids)
        self.svc.configure(when_full="delete_oldest")
        self.svc.backup_now(password=PASSWORD)
        self.assertLess(len(set(ids) & set(self._ids())), 3)

    def test_append_only_destination_refuses_changes(self) -> None:
        ids = self._three_copies()
        self.svc.configure(repo_type="append_only_remote")
        for change in (
            lambda: self.svc.delete_snapshots(ids[:1], password=PASSWORD),
            lambda: self.svc.label_snapshot(ids[0], password=PASSWORD, pinned=True),
            lambda: self.svc.optimize(password=PASSWORD),
            lambda: self.svc.expired_snapshots(password=PASSWORD),
        ):
            with self.assertRaises(BackupError):
                change()
        self.assertEqual(self._ids(), ids)

    def test_browsing_a_copy_and_restoring_a_choice(self) -> None:
        self._write("pasta/a[1].txt", text="1")
        self._write("pasta/a1.txt", text="2")
        self._write("outra/b.txt", text="3")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        copy = self._ids()[0]
        items = self.svc.list_folder(copy, str(self.docs), password=PASSWORD)
        self.assertEqual([(i["name"], i["type"]) for i in items], [("outra", "dir"), ("pasta", "dir")])
        out = self.root / "volta"
        self.svc.restore_files(
            snapshot_id=copy, paths=[str(self.docs / "pasta/a[1].txt")], destination_dir=out, password=PASSWORD
        )
        self.assertEqual([p.name for p in out.rglob("*") if p.is_file()], ["a[1].txt"])

    def test_linked_folder_survives_marking_its_parent(self) -> None:
        home = self.root / "casa"
        disk = self.root / "HDD" / "Documentos"
        disk.mkdir(parents=True)
        home.mkdir()
        (disk / "tese.odt").write_text("tese")
        (home / "nota.txt").write_text("nota")
        (home / "Documents").symlink_to(disk)
        (home / "Outra").symlink_to(self.disk)
        with mock.patch.dict(os.environ, {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "x")}):
            choice = disk_choice([str(home / "Documents")])
            choice.include(str(home), _children)
        self.svc.configure(
            include_paths=sorted(choice.roots), exclude_paths=[str(disk)]  # desmarcada no disco, marcada pelo link
        )
        self.svc.init_repository(password=PASSWORD)
        result = self.svc.backup_now(password=PASSWORD)
        stored = self.svc.list_snapshot_files(self._ids()[0], password=PASSWORD)
        self.assertEqual({Path(p).name for p in stored}, {"tese.odt", "nota.txt"})
        self.assertEqual(result["links_only"], [str(home / "Outra")])

    def test_cache_marker_never_hides_a_chosen_folder(self) -> None:
        self._write("target/CACHEDIR.TAG", text=_CACHE_TAG)
        self._write("target/release/app", text="app")
        self.svc.init_repository(password=PASSWORD)
        self.svc.configure(include_paths=[str(self.docs / "target/release")])
        self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self._stored(), {"target/release/app"})
        self.svc.configure(include_paths=[str(self.docs)], skip_rebuildable=False)
        self.svc.backup_now(password=PASSWORD)
        self.assertIn("target/release/app", self._stored())

    def test_cancelled_restore_leaves_nothing_that_looks_complete(self) -> None:
        self._write("grande.bin", mib=2)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        out = self.root / "volta"
        out.mkdir()
        (out / "ja-estava.txt").write_text("x")
        real_run = self.svc.runner.run

        def _interrupted(argv, **kwargs):
            if argv[1] == "restore":
                stage = Path(argv[argv.index("--target") + 1])
                (stage / "grande.bin").write_bytes(bytes(2 * MIB))
                return CommandResult(tuple(argv), -15, "", "", cancelled=True)
            return real_run(argv, **kwargs)

        with mock.patch.object(self.svc.runner, "run", _interrupted), self.assertRaises(BackupCancelled):
            self.svc.restore_files(
                snapshot_id=self._ids()[0], paths=[str(self.docs)], destination_dir=out, password=PASSWORD
            )
        self.assertEqual([p.name for p in out.iterdir()], ["ja-estava.txt"])

    def test_an_error_in_one_item_does_not_discard_the_others(self) -> None:
        self._write("foto.jpg", text="foto")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        copy = self._ids()[0]
        real_run = self.svc.runner.run

        def _with_error(argv, **kwargs):
            res = real_run(argv, **kwargs)
            if argv[1] == "restore":
                return CommandResult(res.argv, 1, "", "ignoring error for /atalho: symlink: not permitted\nFatal: 1 error")
            return res

        out = self.root / "volta"
        with mock.patch.object(self.svc.runner, "run", _with_error):
            with self.assertRaisesRegex(BackupError, "com-erros-.*atalho"):
                self.svc.restore_files(snapshot_id=copy, paths=[str(self.docs)], destination_dir=out, password=PASSWORD)
        self.assertEqual([p.read_text() for p in out.rglob("foto.jpg")], ["foto"])
        with mock.patch.object(self.svc.runner, "run", return_value=CommandResult((), 1, "", "Fatal: x")):
            with self.assertRaisesRegex(BackupError, "Falha ao restaurar arquivos: Fatal: x"):
                self.svc.restore_files(
                    snapshot_id=copy, paths=[str(self.docs)], destination_dir=self.root / "v2", password=PASSWORD
                )
        self.assertEqual(list((self.root / "v2").iterdir()), [], "sem nada recuperado, não sobra pasta vazia")

    def _docs_with_two_copies(self) -> list[Path]:
        files = [self.docs / f"r{n}.txt" for n in range(12)]
        for path in files:
            path.write_text("relatório com texto de verdade\n" * 300)
        self.svc.configure(retention="minimal", limit_gb=1)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        time.sleep(1.1)  # a hora da cópia é gravada em segundos
        return files

    def test_scrambled_documents_never_replace_the_good_copies(self) -> None:
        for name in ("no lugar", "com outro nome"):
            with self.subTest(name):
                files = self._docs_with_two_copies()
                before = self._ids()
                for path in files:
                    path.write_bytes(_noise(9000))
                    if name != "no lugar":
                        path.rename(path.with_name(f"{path.stem[::-1]}.zzq"))
                for _attempt in range(2):
                    with self.assertRaises(SuspiciousChanges) as raised:
                        self.svc.backup_now(password=PASSWORD, initiated_by="schedule")
                self.assertEqual(sorted(raised.exception.paths), sorted(map(str, files)))
                self.assertEqual(self._ids(), before, "nada copiado nem apagado")
                held = [p for p in self.svc.pending_store.list_open() if p.kind == "backup_held"]
                self.assertEqual(len(held), 1, "um aviso só, mesmo tentando de novo")
                with self.assertRaises(SuspiciousChanges, msg="mudaram mais documentos do que o usuário viu"):
                    self.svc.backup_now(password=PASSWORD, accept_changes=len(files) - 1)
                self.svc.backup_now(password=PASSWORD, accept_changes=len(files))
                self.assertEqual([p for p in self.svc.pending_store.list_open() if p.kind == "backup_held"], [])
                self.svc.backup_now(password=PASSWORD)  # mudanças aceitas não voltam a ser questionadas
                for path in self.docs.iterdir():
                    path.unlink()
                shutil.rmtree(self.repo)
                self.svc._update_state(changes_accepted_at=None, last_complete_id=None, last_backup_at=None)

    def test_renaming_or_moving_does_not_get_around_the_protection(self) -> None:
        def _part(path: Path) -> Path:
            return path.with_name(path.name + ".part")

        ways = {
            "outra extensão de documento": lambda p: p.with_name(f"{p.stem[1:]}.docx"),
            "extensão acrescentada": lambda p: p.with_name(p.name + ".zip"),
            "outra pasta": lambda p: self.docs / "saida" / f"{p.stem[1:]}.bin",
            "fora das regras da cópia": _part,
        }
        files = self._docs_with_two_copies()
        self.svc.configure(exclude_patterns=["*.part"])
        self.svc.backup_now(password=PASSWORD)
        time.sleep(1.1)
        before = self._ids()
        good = files[0].read_bytes()
        for name, target in ways.items():
            with self.subTest(name):
                made = []
                for path in files:
                    made.append(target(path))
                    made[-1].parent.mkdir(exist_ok=True)
                    made[-1].write_bytes(_noise(len(good) + 48))
                    path.unlink()
                with self.assertRaises(SuspiciousChanges) as raised:
                    self.svc.backup_now(password=PASSWORD, initiated_by="schedule")
                self.assertEqual(sorted(raised.exception.paths), sorted(map(str, files)))
                self.assertEqual(self._ids(), before)
                for path, new in zip(files, made, strict=True):
                    new.unlink()
                    path.write_bytes(good)

    def test_a_clock_set_ahead_does_not_blind_the_protection(self) -> None:
        files = self._docs_with_two_copies()
        self.svc._update_state(changes_accepted_at="2099-01-01T00:00:00+00:00", last_backup_at="2099-01-01T00:00:00+00:00")
        for path in files:
            path.write_bytes(_noise(9000))
        with self.assertRaises(SuspiciousChanges):
            self.svc.backup_now(password=PASSWORD)

    def test_recovered_documents_release_the_backup(self) -> None:
        files = self._docs_with_two_copies()
        good = files[0].read_bytes()
        for path in files:
            path.write_bytes(_noise(9000))
        with self.assertRaises(SuspiciousChanges):
            self.svc.backup_now(password=PASSWORD)
        for path in files:
            path.write_bytes(good)
        self.svc.backup_now(password=PASSWORD)
        self.assertEqual(self.svc.pending_store.list_open(), [])

    def test_ordinary_changes_do_not_hold_the_backup(self) -> None:
        files = self._docs_with_two_copies()
        for path in files[:4]:
            path.write_bytes(_noise(9000))  # poucos: pode ser coincidência
        for path in files[4:]:
            path.unlink()  # apagar não é embaralhar
        folder = self.docs / "arquivo morto"
        folder.mkdir()
        for index in range(20):
            (folder / f"velho{index}.pdf").write_bytes(_noise(9000))  # novos: não há versão boa a proteger
        self.svc.backup_now(password=PASSWORD)

    def test_restore_says_what_did_not_come_back(self) -> None:
        odd = os.fsencode(self.docs) + b"/relat\xf3rio.txt"
        with open(odd, "wb") as handle:
            handle.write(b"dados")
        folder = os.fsencode(self.docs) + b"/pasta\xe3"
        os.mkdir(folder)
        with open(folder + b"/dentro\n1.txt", "wb") as handle:
            handle.write(b"dentro")
        os.chmod(folder, 0o500)
        self.addCleanup(os.chmod, folder, 0o700)
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        copy = self._ids()[0]
        items = {i["name"]: i["path"] for i in self.svc.list_folder(copy, str(self.docs), password=PASSWORD)}
        inside = self.svc.list_folder(copy, items["pasta\ufffd"], password=PASSWORD)
        self.assertEqual([i["name"] for i in inside], ["dentro\n1.txt"])
        out = self.root / "volta"
        self.svc.restore_files(snapshot_id=copy, paths=list(items.values()), destination_dir=out, password=PASSWORD)
        came = {os.fsencode(p.name) for p in out.rglob("*") if p.is_file()}
        self.assertEqual(came, {b"relat\xf3rio.txt", b"dentro\n1.txt"})
        os.chmod(os.fsencode(out / str(self.docs).lstrip("/")) + b"/pasta\xe3", 0o700)
        with self.assertRaisesRegex(BackupError, "1 de 2"):
            self.svc.restore_files(
                snapshot_id=copy,
                paths=[items["relat\ufffdrio.txt"], "/nao/existe"],
                destination_dir=self.root / "volta2",
                password=PASSWORD,
            )

    def test_conflict_with_what_is_already_there_loses_nothing(self) -> None:
        self._write("a.txt", text="a")
        self._write("sub/b.txt", text="b")
        self.svc.init_repository(password=PASSWORD)
        self.svc.backup_now(password=PASSWORD)
        for name, make in (("arquivo", lambda p: p.write_text("meu")), ("link", lambda p: p.symlink_to(self.disk))):
            with self.subTest(name):
                out = self.root / f"volta-{name}"
                place = out / str(self.docs / "sub").lstrip("/")
                place.parent.mkdir(parents=True)
                make(place)
                before = sorted(self.disk.iterdir())
                with self.assertRaisesRegex(BackupError, "com-erros-"):
                    self.svc.restore_files(
                        snapshot_id=self._ids()[0], paths=[str(self.docs)], destination_dir=out, password=PASSWORD
                    )
                self.assertEqual([p.read_text() for p in out.rglob("b.txt")], ["b"])
                self.assertEqual([p.read_text() for p in out.rglob("a.txt")], ["a"])
                self.assertEqual(sorted(self.disk.iterdir()), before, "nada é gravado através de um link")
                self.assertTrue(place.is_symlink() or place.read_text() == "meu")

    def test_long_choices_are_split_into_several_calls(self) -> None:
        paths = [f"/casa/{'x' * 80}/{index}.txt" for index in range(20_000)]
        batches = _include_batches(paths)
        self.assertGreater(len(batches), 1)
        self.assertEqual([arg for batch in batches for arg in batch[1::2]], paths)

    def test_cleaning_never_needs_much_free_space(self) -> None:
        """Regravar tudo de uma vez dobraria o espaço em uso e, com o disco cheio, impediria a limpeza."""
        self._write("fixo.bin", mib=60)
        self.svc.configure(retention="all")
        self.svc.init_repository(password=PASSWORD)
        for index in range(2):
            for piece in range(12):
                self._write(f"p{piece}.bin", mib=3)
            self.svc.backup_now(password=PASSWORD)
        first = self._ids()[0]
        free = 70 * MIB
        start = folder_size(self.repo)
        peak = [start]
        stop = threading.Event()

        def _watch() -> None:
            while not stop.wait(0.01):
                peak[0] = max(peak[0], folder_size(self.repo))

        def _usage(_path: object) -> mock.Mock:
            return mock.Mock(free=max(0, start + free - folder_size(self.repo)), total=1024**4)

        watcher = threading.Thread(target=_watch)
        watcher.start()
        try:
            with mock.patch("mintsec.restic_repo.shutil.disk_usage", _usage):
                freed = self.svc.delete_snapshots([first], password=PASSWORD)
        finally:
            stop.set()
            watcher.join()
        self.assertGreater(freed, 30 * MIB)
        self.assertLess(peak[0], start + free)

    def test_disk_inside_a_folder_going_away_is_noticed(self) -> None:
        self._write("a.txt", text="a")
        inner = self.docs / "fotos"
        inner.mkdir()
        self._write("fotos/f.jpg", text="f")
        self.svc.configure(cross_mounts=True, retention="minimal")
        self.svc.init_repository(password=PASSWORD)
        with mock.patch("mintsec.services.recovery.mounts_inside", return_value=[str(inner)]):
            self.assertFalse(self.svc.backup_now(password=PASSWORD)["partial"])
        (inner / "f.jpg").unlink()
        for index in range(3):
            self._write("a.txt", text=str(index))
            self.assertEqual(self.svc.backup_now(password=PASSWORD)["missing"], [str(inner)])
        files = [f for copy in self._ids() for f in self.svc.list_snapshot_files(copy, password=PASSWORD)]
        self.assertIn(str(inner / "f.jpg"), files, "a última cópia completa é mantida")
        self.svc.configure(cross_mounts=False)
        self.assertEqual(self.svc.missing_sources(), [])

    def test_new_copy_survives_a_clock_that_was_ahead(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        repo = self.svc._repository(PASSWORD)
        for day in (1, 2):
            repo.run("backup", "--tag", "nodusguard", "--host", repo.host, "--time", f"2031-01-0{day} 10:00:00", str(self.docs))
        self.svc.configure(include_paths=[str(self.docs), str(self.root / "sumiu")], retention="minimal")
        before = set(self._ids())
        self.svc.backup_now(password=PASSWORD)
        self.assertTrue(set(self._ids()) - before)

    def test_failing_to_clean_up_does_not_hide_a_good_copy(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        with mock.patch("mintsec.restic_repo.ResticRepository.expired", side_effect=BackupError("travado")):
            result = self.svc.backup_now(password=PASSWORD)
        self.assertEqual(result["cleanup_error"], "travado")
        self.assertEqual(self.svc.history_store.query(module_id="recovery", limit=1)[0].action, "Cópia pessoal concluída")

    def test_result_is_not_written_to_another_destination(self) -> None:
        self._write("a.txt", text="a")
        self.svc.init_repository(password=PASSWORD)
        other = str(self.disk / "outro")
        real = self.svc._selection

        def _switch():
            self.svc.configure(repo_path=other)
            return real()

        with mock.patch.object(self.svc, "_selection", _switch):
            self.svc.backup_now(password=PASSWORD)
        state = self.svc.current_config()
        self.assertEqual((state["repo_path"], state["initialized"], state["last_backup_at"]), (other, False, None))

    def test_wrong_password_is_recognised_everywhere(self) -> None:
        self.svc.init_repository(password=PASSWORD)
        with self.assertRaises(WrongPassword):
            self.svc.list_snapshots(password="outra")

    def test_server_password_is_never_shown(self) -> None:
        for url in ("rest:http://ana@exemplo.com:s3nha@host:8000/x", "rest:https://ana:s3/n@ha@host/x"):
            self.assertNotRegex(public_name(url), "s3|nha")
        self.assertEqual(public_name("rest:https://host/x"), "rest:https://host/x")

    def test_changing_an_option_after_recommended_brings_choices_back(self) -> None:
        self.svc.configure(limit_gb=300, retention="all", exclude_types=["videos"])
        self.svc.use_recommended()
        self.svc.configure(schedule_days=3)
        state = self.svc.current_config()
        self.assertEqual((state["limit_gb"], state["retention"], state["schedule_days"]), (300, "all", 3))

    def test_modes_switch_without_losing_manual_choices(self) -> None:
        self.svc.configure(limit_gb=77, exclude_types=["videos"], keep={"daily": 2}, retention="custom")
        manual = {k: self.svc.current_config()[k] for k in PLAN_DEFAULTS}
        with mock.patch.object(self.svc, "default_sources", return_value=[str(self.docs)]):
            self.svc.use_recommended()
        state = self.svc.current_config()
        self.assertEqual((state["mode"], state["include_paths"], state["retention"]), ("recommended", [], "balanced"))
        self.assertGreaterEqual(state["limit_gb"], 1)
        self.svc.use_manual()
        state = self.svc.current_config()
        self.assertEqual({k: state[k] for k in PLAN_DEFAULTS}, manual)
        self.assertEqual(state["mode"], "manual")

    def test_choices_from_the_previous_version_are_kept(self) -> None:
        old = {"repo_path": "/x", "limit_gb": 50, "retention": "long", "include_paths": ["/a"], "schedule_days": 7,
               "skip_rebuildable": True, "max_file_mb": 0}
        self.svc.state_path.write_text(json.dumps(old))
        state = self.svc.current_config()
        self.assertEqual((state["mode"], state["limit_gb"], state["cross_mounts"]), ("manual", 50, True))
        self.svc.state_path.write_text(json.dumps({**old, "limit_gb": 20, "retention": "balanced", "include_paths": []}))
        state = self.svc.current_config()
        self.assertEqual((state["mode"], state["cross_mounts"]), ("recommended", True))

    def test_invalid_options_change_nothing(self) -> None:
        before = self.svc.current_config()
        for options in (
            {"include_paths": ["relativo"]},
            {"exclude_paths": ["/a/../b"]},
            {"exclude_patterns": ["a/b"]},
            {"retention": "x"},
            {"when_full": "x"},
            {"compression": "x"},
            {"keep": {"daily": 0}},
        ):
            with self.subTest(options), self.assertRaises(ValueError):
                self.svc.configure(limit_gb=3, **options)
        self.assertEqual(self.svc.current_config(), before)

    def test_laptop_on_battery_waits(self) -> None:
        self.svc.init_repository(password=PASSWORD)
        self.svc.remember_password(PASSWORD)
        self.svc.enable(skip_on_battery=True)
        with mock.patch("mintsec.services.recovery.on_battery", return_value=True):
            self.assertFalse(self.svc.is_auto_backup_due())
            self.svc.configure(skip_on_battery=False)
            self.assertTrue(self.svc.is_auto_backup_due())


if __name__ == "__main__":
    unittest.main()
