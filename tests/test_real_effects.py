"""Recursos da 0.4.0: filtro DNS, vigias, avisos, versão nova e opções que precisam ter efeito."""

from __future__ import annotations

import ast
import dataclasses
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from gi.repository import Gio, GLib

from mintsec import dns_filter, update_check
from mintsec.backup_plan import PLAN_DEFAULTS
from mintsec.config import ConfigStore, SuiteConfig
from mintsec.contracts import ModuleState, load_manifests
from mintsec.dns_filter import BLOCK_LISTS, FilterFiles, find_conflict, parse_domains, protects_system
from mintsec.history import HistoryStore
from mintsec.pending import PendingDecision, PendingStore
from mintsec.runner import CommandResult
from mintsec.services.browsing import BrowsingService
from mintsec.update_check import UpdateChecker
from mintsec.user_dirs import user_dirs
from mintsec_ui.desktop_notify import DesktopNotifier
from mintsec_ui.watchers import DownloadWatcher, RemovableMediaWatcher

SRC = Path(__file__).resolve().parents[1] / "src"


def _run_loop(seconds: float, until=lambda: False) -> None:
    context = GLib.MainContext.default()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not until():
        while context.pending():
            context.iteration(False)
        time.sleep(0.01)


class _TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class OptionsHaveEffectTests(unittest.TestCase):
    """Uma opção salva e exibida, mas que nenhum código consulta, engana o usuário."""

    # Onde a opção só é declarada, exibida ou gravada: não conta como efeito
    _ONLY_STORES = {"mintsec/config.py", "mintsec_ui/pages/settings.py", "mintsec_ui/i18n.py"}

    def _attributes_read(self) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for path in SRC.rglob("*.py"):
            name = str(path.relative_to(SRC))
            if name in self._ONLY_STORES:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                    found.setdefault(node.attr, set()).add(name)
        return found

    def test_every_setting_is_consulted_outside_the_settings_page(self) -> None:
        read = self._attributes_read()
        # Consumidos dentro do próprio config.py, por is_protection_paused_now()
        indirect = {"protection_pause_mode", "protection_paused_until"}
        unused = [
            f.name for f in dataclasses.fields(SuiteConfig) if f.name not in read and f.name not in indirect
        ]
        self.assertEqual(unused, [], "opções sem nenhum efeito")

    def test_every_backup_option_is_consulted(self) -> None:
        text = (SRC / "mintsec/services/recovery.py").read_text(encoding="utf-8")
        validation = text[text.index("    def _validated_plan(") : text.index("    def use_recommended(")]
        elsewhere = text.replace(validation, "")
        for option in PLAN_DEFAULTS:
            self.assertIn(f'"{option}"', validation)
            self.assertGreaterEqual(elsewhere.count(f'"{option}"'), 1, f"{option} é gravada e nunca usada")


class UserDirsTests(_TempDirTest):
    def test_configured_and_fallback_folders_without_repeats(self) -> None:
        config = self.root / "config"
        config.mkdir()
        (config / "user-dirs.dirs").write_text(
            'XDG_DESKTOP_DIR="$HOME/Área de trabalho"\nXDG_DOWNLOAD_DIR="$HOME/Baixados"\n'
            'XDG_MUSIC_DIR="$HOME/"\nXDG_PICTURES_DIR="relativo"\n',
            encoding="utf-8",
        )
        for name in ("Área de trabalho", "Baixados", "Documents", "Documentos"):
            (self.root / name).mkdir()
        (self.root / "Downloads").symlink_to(self.root / "Baixados")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config)}):
            self.assertEqual(
                [p.name for p in user_dirs("DESKTOP", "DOWNLOAD", "DOCUMENTS", "MUSIC", home=self.root)],
                ["Área de trabalho", "Baixados", "Documents", "Documentos"],
            )


class DnsFilterTests(_TempDirTest):
    def setUp(self) -> None:
        super().setUp()
        self.files = FilterFiles(self.root)
        self.lists = {
            "ameaca": {f"mal{i}.example.com" for i in range(60_000)},
            "golpe": {f"golpe{i}.shop" for i in range(2_000)},
            "mineracao": {f"mina{i}.net" for i in range(200)},
        }

    def _fetch(self, url: str) -> str:
        category = next(item.category for item in BLOCK_LISTS if item.url == url)
        content = self.lists[category]
        if isinstance(content, Exception):
            raise content
        return "\n".join(["# comentário", *sorted(content)])

    def test_only_valid_domains_are_accepted(self) -> None:
        text = (
            "# x\nEvil.COM\n0.0.0.0 hosts.example\n127.0.0.1 outro.example # nota\n"
            "1.2.3.4\nlocalhost\na/b.com\nx.com/1.1.1.1\n-a.com\nserver=/x.com/\n"
        )
        self.assertEqual(parse_domains(text), {"evil.com", "hosts.example", "outro.example"})

    def test_essential_services_are_never_blocked(self) -> None:
        self.assertTrue(protects_system("com"))
        self.assertTrue(protects_system("ubuntu.com"))
        self.assertTrue(protects_system("security.ubuntu.com"))
        self.assertFalse(protects_system("naoubuntu.com"))
        self.lists["golpe"] |= {"ubuntu.com", "raw.githubusercontent.com", "com"}
        self.files.update(self._fetch)
        self.assertIsNone(self.files.find_block("archive.ubuntu.com"))
        self.assertIsNone(self.files.find_block("raw.githubusercontent.com"))

    def test_a_whole_country_or_the_filter_itself_is_never_blocked(self) -> None:
        self.lists["golpe"] |= {"com.br", "gov.br", "co.uk", "com.vn", "nodusguard.internal", dns_filter.CANARY_DOMAIN, "co.cc"}
        self.files.update(self._fetch)
        for domain in ("banco.com.br", "receita.gov.br", "loja.co.uk", "loja.com.vn", dns_filter.CANARY_DOMAIN):
            self.assertIsNone(self.files.find_block(domain), domain)
        self.assertIsNotNone(self.files.find_block("golpe.co.cc"), "domínio gratuito, bloqueado de propósito")
        self.assertFalse(protects_system("golpista.com.br"))

    def test_a_list_too_big_for_the_memory_is_refused(self) -> None:
        self.files.update(self._fetch)
        with mock.patch.object(dns_filter, "_MAX_DOMAINS", 62_100):
            status = self.files.update(self._fetch)
        self.assertEqual((len(status["failures"]), status["domains"]), (1, 62_200))

    def test_broken_downloads_are_refused_without_stopping_the_others(self) -> None:
        body = b"inteiro.example\nloja.exemplo.com.br"

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/lixo":
                    self.wfile.write(b"\x00\xff\r\n")
                    return
                self.send_response(200)
                if self.path == "/partes":
                    self.send_header("Transfer-Encoding", "chunked")
                elif self.path != "/sem-tamanho":
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write({"/partes": b"ff\r\nabc", "/cortado": body[:-3]}.get(self.path, body))

        _Handler.protocol_version = "HTTP/1.0"
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        self.assertEqual(dns_filter._download(f"{base}/certo"), body.decode())
        self.assertEqual(dns_filter._download(f"{base}/sem-tamanho"), "inteiro.example\n", "a última pode ter sido cortada")
        for path in ("cortado", "partes", "lixo"):
            with self.subTest(path), self.assertRaises((OSError, ValueError)):
                dns_filter._download(f"{base}/{path}")
        with mock.patch.object(dns_filter, "_DOWNLOAD_SECONDS", -1), self.assertRaises(TimeoutError):
            dns_filter._download(f"{base}/certo")

    def test_failed_or_shrunken_list_keeps_previous_version(self) -> None:
        first = self.files.update(self._fetch)
        self.assertEqual(first["domains"], 62_200)
        self.lists["ameaca"] = OSError("sem rede")
        self.lists["golpe"] = {"so.um"}
        second = self.files.update(self._fetch)
        self.assertEqual(second["domains"], 62_200)
        self.assertEqual(len(second["failures"]), 2)
        self.assertEqual(second["updated_at"], first["updated_at"])
        self.assertEqual(self.files.find_block("sub.golpe7.shop"), ("golpe7.shop", "golpe"))

    def test_nothing_downloaded_writes_nothing(self) -> None:
        self.lists = dict.fromkeys(self.lists, OSError("sem rede"))
        with self.assertRaises(RuntimeError):
            self.files.update(self._fetch)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_exception_removes_rule_and_reaches_normal_dns(self) -> None:
        self.files.update(self._fetch)
        self.files.set_exceptions(["golpe7.shop", "mal1.example.com"])
        self.assertIsNone(self.files.find_block("mal1.example.com"))
        self.files.set_exceptions(["golpe7.shop", "example.com"])
        active = (self.root / "servers.conf").read_text(encoding="utf-8").splitlines()
        self.assertNotIn("server=/golpe7.shop/", active)
        self.assertIn("server=/golpe8.shop/", active)
        self.assertIn("server=/golpe7.shop/#", active)
        self.assertFalse([line for line in active if "mal1.example.com" in line], "liberar o pai libera o filho")
        self.assertIsNone(self.files.find_block("www.golpe7.shop"))
        self.files.update(self._fetch)
        self.assertNotIn("server=/golpe7.shop/", (self.root / "servers.conf").read_text(encoding="utf-8").splitlines())

    @unittest.skipUnless(shutil.which("dnsmasq") or os.path.exists("/usr/sbin/dnsmasq"), "dnsmasq não instalado")
    def test_generated_configuration_is_accepted_by_dnsmasq(self) -> None:
        self.files.update(self._fetch)
        self.files.set_exceptions(["golpe7.shop"])
        self.files.write_config()
        binary = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
        res = subprocess.run(
            [binary, "--test", f"--conf-file={self.root / 'dnsmasq.conf'}"], capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_attach_does_not_touch_dns_when_filter_is_silent(self) -> None:
        with (
            mock.patch.object(dns_filter, "_answers_directly", return_value=False),
            mock.patch.object(dns_filter.time, "monotonic", side_effect=[0.0, 99.0]),
            mock.patch.object(dns_filter, "_run") as run,
            mock.patch.object(dns_filter.subprocess, "Popen") as popen,
            mock.patch.object(dns_filter.signal, "signal"),
            self.assertRaises(RuntimeError),
        ):
            popen.return_value.poll.return_value = None
            (self.root / "blocked.conf").write_text("server=/x.com/\n", encoding="utf-8")
            dns_filter.FilterDaemon(self.files).run()
        self.assertNotIn("add", [arg for call in run.call_args_list for arg in call.args])
        popen.return_value.terminate.assert_called_once()

    def test_conflicts_that_make_the_filter_useless_or_leaky(self) -> None:
        stub = self.root / "resolv.conf"
        stub.write_text("nameserver 127.0.0.53\nsearch lan\n", encoding="utf-8")
        ours = "Global:\nLink 2 (enp3s0): lan\nLink 4 (tailscale0): tail1.ts.net ~0.e.1.a.c.f.d.7.ip6.arpa\nLink 9 (nodus0): ~.\n"
        plain = "Global: no\nLink 2 (enp3s0): no\nLink 9 (nodus0): no\n"
        self.assertIsNone(find_conflict(ours, plain, stub))
        self.assertEqual(find_conflict(ours + "Link 12 (wg0): ~.\n", plain, stub), ("vpn", "wg0"))
        # Listas longas, como as do Tailscale, continuam nas linhas seguintes
        wrapped = ours.replace("ip6.arpa\n", "ip6.arpa\n        ~100.100.in-addr.arpa\n        ~ts.net ~.\n")
        self.assertEqual(find_conflict(wrapped, plain, stub), ("vpn", "tailscale0"))
        self.assertEqual(find_conflict(ours.replace("Global:", "Global: ~."), plain, stub), ("global", ""))
        self.assertEqual(
            find_conflict(ours, plain.replace("(enp3s0): no", "(enp3s0): opportunistic"), stub),
            ("dns_over_tls", "enp3s0"),
        )
        stub.write_text("nameserver 1.1.1.1\n", encoding="utf-8")
        self.assertEqual(find_conflict(ours, plain, stub), ("resolv_conf", ""))

    def test_upstream_never_points_back_to_the_filter(self) -> None:
        manager, resolved = self.root / "nm.conf", self.root / "resolved.conf"
        resolved.write_text("nameserver 10.0.0.1\nnameserver 127.0.0.77\n", encoding="utf-8")
        for text, expected in ((None, "10.0.0.1"), ("# vazio\n", "10.0.0.1"), ("nameserver 10.0.0.9\n", "10.0.0.9")):
            if text is not None:
                manager.write_text(text, encoding="utf-8")
            self.files.write_upstream((manager, resolved))
            self.assertEqual((self.root / "upstream.conf").read_text(encoding="utf-8"), f"nameserver {expected}\n")

    def test_filter_steps_aside_for_a_vpn_and_returns(self) -> None:
        domains = {"nodus0": False, "wg0": False}

        def _run(*argv: str, check: bool = True):
            if argv[:3] == ("ip", "link", "add"):
                domains["nodus0"] = True
            elif argv[:3] == ("ip", "link", "delete"):
                domains["nodus0"] = False
            out = "Global:\n" + "".join(f"Link 5 ({n}): ~.\n" for n, on in domains.items() if on)
            return mock.Mock(stdout=out if argv == ("resolvectl", "domain") else "", returncode=0)

        daemon = dns_filter.FilterDaemon(self.files)
        with (
            mock.patch.object(dns_filter, "_run", _run),
            mock.patch.object(dns_filter, "_link_has_address", lambda: domains["nodus0"]),
            mock.patch.object(dns_filter, "find_conflict", lambda d, t: find_conflict(d, t, self.root / "nada")),
        ):
            for vpn in (False, True, False):
                domains["wg0"] = vpn
                daemon.sync()
                self.assertEqual(domains["nodus0"], not vpn)

    def test_update_fails_loudly_when_rules_are_not_reloaded(self) -> None:
        refused = mock.Mock(returncode=1, stderr="Operation not permitted")
        with (
            mock.patch.object(dns_filter.FilterFiles, "update", return_value={}),
            mock.patch.object(dns_filter, "_run", return_value=refused),
        ):
            self.assertEqual(dns_filter.main(["update"]), 1)


class _DnsRunner:
    """systemctl e getent de um sistema em que o filtro pode iniciar sem ser usado."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.running = False
        self.reaches_filter = True
        self.domains = "Global:\nLink 9 (nodus0): ~.\n"

    def which(self, binary: str) -> str:
        return f"/usr/bin/{binary}"

    def run(self, argv, **_kwargs) -> CommandResult:
        self.calls.append(argv)
        out, code = "", 0
        if argv[0] == "dpkg-query":
            out = "install ok installed\t2.91\n"
        elif argv[0] == "systemctl":
            self.running = "disable" not in argv and (self.running or "restart" in argv)
        elif argv == ["resolvectl", "domain"]:
            out = self.domains
        elif argv[0] == "getent":
            active = self.running and self.reaches_filter
            out, code = ("127.0.0.77 STREAM filtro\n", 0) if active else ("", 2)
        return CommandResult(tuple(argv), code, out, "")


class BrowsingServiceTests(_TempDirTest):
    def setUp(self) -> None:
        super().setUp()
        self.runner = _DnsRunner()
        # O resolv.conf desta máquina não pode decidir o resultado
        patcher = mock.patch.object(dns_filter, "RESOLV_CONF", self.root / "resolv.conf")
        patcher.start()
        self.addCleanup(patcher.stop)
        state = self.root / "dns"
        state.mkdir()
        self.files = FilterFiles(state)
        (state / "blocked.conf").write_text("# categoria=golpe\nserver=/ruim.shop/\n", encoding="utf-8")
        self._set_updated(datetime.now().astimezone())
        self.legacy = self.root / "99-mintsec-dns.conf"
        self.svc = BrowsingService(
            manifest=load_manifests()["browsing"],
            config_store=ConfigStore(self.root / "settings.json"),
            pending_store=PendingStore(self.root / "pending.json"),
            history_store=HistoryStore(self.root / "history.db"),
            runner=self.runner,
            filter_files=self.files,
            legacy_dropin=self.legacy,
        )

    def _set_updated(self, when: datetime) -> None:
        (self.files.dir / "status.json").write_text(
            json.dumps({"updated_at": when.isoformat(), "domains": 1}), encoding="utf-8"
        )

    def test_active_only_when_lookups_reach_the_filter(self) -> None:
        self.assertEqual(self.svc.query_status().state, ModuleState.DESATIVADO)
        self.legacy.write_text("[main]\ndns=dnsmasq\n", encoding="utf-8")
        self.assertEqual(self.svc.enable().state, ModuleState.ATIVO)
        self.assertFalse(self.legacy.exists(), "o ajuste antigo da rede é desfeito")
        self.runner.reaches_filter = False
        self.assertEqual(self.svc.query_status().state, ModuleState.DEGRADADO)
        self.assertEqual(self.svc.disable().state, ModuleState.DESATIVADO)

    def test_vpn_pause_is_explained_and_not_undone(self) -> None:
        # O canário responde mesmo assim: sozinho, ele daria um falso "ativo"
        self.runner.domains += "Link 12 (wg0): ~.\n"
        status = self.svc.enable()
        self.assertEqual(status.state, ModuleState.DEGRADADO)
        self.assertIn("wg0", status.evidence)
        self.assertTrue(self.runner.running)
        self.runner.domains = "Global: ~.\n"
        with self.assertRaises(RuntimeError):
            self.svc.enable()
        self.assertFalse(self.runner.running)

    def test_pasted_domain_is_cleaned(self) -> None:
        self.svc.add_local_exception("  Colado.com.\n")
        self.assertEqual(self.files.exceptions(), ["colado.com"])
        for bad in ("a.com\nb.com", "a b.com", "x.com/1.1.1.1"):
            with self.assertRaises(ValueError):
                self.svc.add_local_exception(bad)

    def test_enable_is_undone_when_system_does_not_use_the_filter(self) -> None:
        self.runner.reaches_filter = False
        with self.assertRaises(RuntimeError):
            self.svc.enable()
        self.assertFalse(self.runner.running)
        self.assertEqual(self.svc.query_status().state, ModuleState.DESATIVADO)

    def test_old_lists_are_not_reported_as_fully_active(self) -> None:
        self.svc.enable()
        self._set_updated(datetime.now().astimezone() - timedelta(days=8))
        self.assertEqual(self.svc.query_status().state, ModuleState.DEGRADADO)

    def test_lookup_explains_rule_and_exception(self) -> None:
        self.assertEqual(self.svc.lookup_block_origin("www.ruim.shop")["rule"], "ruim.shop")
        self.svc.add_local_exception("ruim.shop")
        found = self.svc.lookup_block_origin("www.ruim.shop")
        self.assertFalse(found["blocked"])
        self.assertEqual(found["origin"], "Exceção local ativa")
        self.svc.remove_local_exception("ruim.shop")
        self.assertTrue(self.svc.lookup_block_origin("ruim.shop")["blocked"])


class DownloadWatcherTests(_TempDirTest):
    def setUp(self) -> None:
        super().setUp()
        self.ready: list[list[str]] = []
        self.accept = True
        patcher = mock.patch("mintsec_ui.watchers._SETTLE_SECONDS", 0.3)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.watcher = DownloadWatcher(self._on_ready)
        self.watcher.start([self.root])
        self.addCleanup(self.watcher.stop)

    def _on_ready(self, paths: list[str]) -> bool:
        self.ready.append(sorted(Path(p).name for p in paths))
        return self.accept

    def test_partial_download_is_delivered_only_after_rename(self) -> None:
        partial = self.root / "programa.deb.crdownload"
        partial.write_bytes(b"x" * 100)
        _run_loop(2.5)
        self.assertEqual(self.ready, [])
        partial.rename(self.root / "programa.deb")
        _run_loop(6, lambda: bool(self.ready))
        self.assertEqual(self.ready, [["programa.deb"]])

    def test_firefox_placeholder_empty_file_and_links_are_ignored(self) -> None:
        (self.root / "foto.zip").touch()
        (self.root / "foto.zip.part").write_bytes(b"x")
        (self.root / "atalho").symlink_to("/etc/hostname")
        _run_loop(3)
        self.assertEqual(self.ready, [])

    def test_temporary_looking_names_wait_but_do_not_escape(self) -> None:
        with mock.patch("mintsec_ui.watchers._PARTIAL_SETTLE_SECONDS", 1.5):
            for name in (".oculto.sh", "virus.tmp", "x.exe", "x.exe.part"):
                (self.root / name).write_bytes(b"x")
            _run_loop(8, lambda: sum(map(len, self.ready)) >= 4)
        self.assertEqual({n for group in self.ready for n in group}, {".oculto.sh", "virus.tmp", "x.exe", "x.exe.part"})

    def test_existing_and_new_subfolders_are_watched(self) -> None:
        self.watcher.stop()
        old = self.root / "Telegram Desktop"
        old.mkdir()
        self.watcher.start([self.root])
        (old / "foto.apk").write_bytes(b"x")
        _run_loop(5, lambda: bool(self.ready))
        self.assertEqual(self.ready, [["foto.apk"]])
        new = self.root / "nova"
        new.mkdir()
        (new / "a.txt").write_bytes(b"x")
        _run_loop(5, lambda: len(self.ready) > 1)
        self.assertEqual(self.ready[1], ["nova"], "pasta nova é entregue inteira")
        (new / "b.txt").write_bytes(b"x")
        _run_loop(5, lambda: len(self.ready) > 2)
        self.assertEqual(self.ready[2], ["b.txt"])

    def test_refused_files_are_offered_again(self) -> None:
        self.accept = False
        (self.root / "a.txt").write_text("a", encoding="utf-8")
        _run_loop(5, lambda: bool(self.ready))
        self.accept = True
        _run_loop(5, lambda: len(self.ready) > 1)
        self.assertEqual(self.ready[:2], [["a.txt"], ["a.txt"]])
        count = len(self.ready)
        _run_loop(2)
        self.assertEqual(len(self.ready), count, "entregue uma vez só")


class RemovableMediaTests(unittest.TestCase):
    def test_only_removable_drives_with_a_local_path(self) -> None:
        seen: list[tuple[str, str]] = []
        watcher = RemovableMediaWatcher(lambda name, path: seen.append((name, path)))

        def _mount(*, removable: bool, media: bool = False, drive: bool = True, path: str | None = "/media/x/PEN"):
            m = mock.Mock()
            m.get_drive.return_value = (
                mock.Mock(is_removable=lambda: removable, is_media_removable=lambda: media) if drive else None
            )
            m.get_root.return_value.get_path.return_value = path
            m.get_name.return_value = "PEN"
            return m

        for mount in (
            _mount(removable=False),
            _mount(removable=True, drive=False),
            _mount(removable=True, path=None),
            _mount(removable=True),
            _mount(removable=False, media=True),
        ):
            watcher._on_mount_added(None, mount)
        self.assertEqual(seen, [("PEN", "/media/x/PEN")] * 2)


class _FakeBus:
    def __init__(self) -> None:
        self.sent: list[tuple] = []

    def signal_subscribe(self, *_args) -> int:
        return 1

    def signal_unsubscribe(self, _signal_id: int) -> None:
        pass

    def call_sync(self, *args) -> GLib.Variant:
        payload = args[4].unpack()
        self.sent.append(payload)
        return GLib.Variant("(u)", (payload[1] or 100 + len(self.sent),))


class DesktopNotifierTests(_TempDirTest):
    def setUp(self) -> None:
        super().setUp()
        self.store = ConfigStore(self.root / "settings.json")
        self.bus = _FakeBus()
        self.notifier = DesktopNotifier(self.store, connection=self.bus)

    def test_grouping_option_replaces_or_stacks(self) -> None:
        for _ in range(2):
            self.notifier.send(subject="a", title="t", body="b")
        self.assertEqual([p[1] for p in self.bus.sent], [0, 101])
        self.store.update(notifications_grouped=False)
        self.notifier.send(subject="a", title="t", body="b")
        self.assertEqual(self.bus.sent[-1][1], 0)

    def test_silent_modes_and_markup(self) -> None:
        self.notifier.send(subject="a", title="t", body="<b>x</b>")
        self.assertEqual(self.bus.sent[0][4], "&lt;b&gt;x&lt;/b&gt;")
        for option in ("do_not_disturb", "game_mode"):
            self.store.update(**{option: True})
            self.assertFalse(self.notifier.send(subject="a", title="t", body="b"))
            self.store.update(**{option: False})
        self.assertEqual(len(self.bus.sent), 1)

    def test_action_runs_until_notification_is_closed(self) -> None:
        clicks: list[int] = []
        self.notifier.send(subject="a", title="t", body="b", actions={"ver": ("Ver", lambda: clicks.append(1))})
        invoke = ("", "", "", "ActionInvoked", GLib.Variant("(us)", (101, "ver")))
        self.notifier._on_signal(None, *invoke)
        self.notifier._on_signal(None, "", "", "", "NotificationClosed", GLib.Variant("(uu)", (101, 2)))
        self.notifier._on_signal(None, *invoke)
        self.assertEqual(clicks, [1])


class UpdateCheckTests(_TempDirTest):
    def _checker(self, tag: object) -> UpdateChecker:
        return UpdateChecker(self.root / "app_update.json", fetch=lambda: {"tag_name": tag})

    def test_only_newer_versions_are_announced(self) -> None:
        with mock.patch.object(update_check.mintsec, "__version__", "0.9.0"):
            self.assertEqual(self._checker("v0.10.0").check(), "0.10.0")
            self.assertIsNone(self._checker("v0.9.0").check())
            self.assertIsNone(self._checker("v0.8.9").check())
            for bad in (None, "nightly", "v1.2.3-rc1", "<b>"):
                with self.assertRaises(ValueError):
                    self._checker(bad).check()

    def test_checked_once_a_day(self) -> None:
        checker = self._checker("v0.1.0")
        self.assertTrue(checker.is_due())
        checker.check()
        now = datetime.now().astimezone()
        self.assertFalse(checker.is_due(now=now + timedelta(hours=23)))
        self.assertTrue(checker.is_due(now=now + timedelta(hours=25)))
        self.assertTrue(checker.is_due(now=now - timedelta(days=2)), "relógio atrasado não pode parar a consulta")


class PendingNotificationTests(_TempDirTest):
    def test_new_file_in_same_detection_is_announced_again(self) -> None:
        store = PendingStore(self.root / "pending.json")

        def _add(path: str) -> PendingDecision:
            return store.create(
                kind="quarantine_detection",
                module_id="antimalware",
                title="Ameaça",
                summary="",
                evidence="Eicar",
                app_name="x",
                affected_paths=[path],
            )

        first = _add("/a")
        store.mark_notified(first.pending_id, ["/a"])
        _add("/a")
        self.assertTrue(store.list_open()[0].metadata.get("notified"))
        _add("/b")
        self.assertFalse(store.list_open()[0].metadata.get("notified"))


    def test_settling_one_file_keeps_the_others_open(self) -> None:
        store = PendingStore(self.root / "pending.json")
        item = store.create(kind="quarantine_detection", module_id="antimalware", title="t", summary="", evidence="",
                            app_name="setup.exe", affected_paths=["/a/setup.exe", "/b/setup.exe"])
        store.settle_path(item.pending_id, "/a/setup.exe", resolution="quarantined")
        self.assertEqual(store.list_open()[0].affected_paths, ["/b/setup.exe"])
        store.settle_path(item.pending_id, "/b/setup.exe", resolution="quarantined")
        self.assertEqual(store.count_open(), 0)
        self.assertEqual(store.get(item.pending_id).status, "quarantined")

    def test_notice_does_not_hide_a_file_added_meanwhile(self) -> None:
        store = PendingStore(self.root / "pending.json")
        item = store.create(kind="quarantine_detection", module_id="antimalware", title="t", summary="", evidence="",
                            app_name="x", affected_paths=["/a"])
        store.create(kind="quarantine_detection", module_id="antimalware", title="t", summary="", evidence="",
                     app_name="x", affected_paths=["/b"])
        store.mark_notified(item.pending_id, ["/a"])
        self.assertFalse(store.list_open()[0].metadata.get("notified"))
        self.assertEqual(store.list_open()[0].affected_paths, ["/a", "/b"])

    def test_two_processes_do_not_lose_each_other_s_alerts(self) -> None:
        code = (
            "import sys; from pathlib import Path; from mintsec.pending import PendingStore\n"
            "s = PendingStore(Path(sys.argv[1]))\n"
            "for i in range(40): s.create(kind='k', module_id='m', title='t', summary='', evidence='',"
            " app_name=f'{sys.argv[2]}{i}')\n"
        )
        path = self.root / "pending.json"
        env = {**os.environ, "PYTHONPATH": str(SRC)}
        procs = [subprocess.Popen([sys.executable, "-c", code, str(path), n], env=env) for n in "abc"]
        self.assertEqual([p.wait(timeout=60) for p in procs], [0, 0, 0])
        self.assertEqual(PendingStore(path).count_open(), 120)


if __name__ == "__main__":
    unittest.main()
