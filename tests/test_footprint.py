"""Garantias de leveza: o aplicativo fica aberto o dia todo e não pode pesar no PC."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from mintsec.document_watch import DocumentWatcher

REPO_ROOT = Path(__file__).resolve().parents[1]


class FootprintTests(unittest.TestCase):
    def test_launchers_ignore_code_from_the_user_folder(self) -> None:
        """Um usercustomize.py do usuário já somou 94 MB ao aplicativo, e poderia ser malicioso."""
        for script in (REPO_ROOT / "bin").iterdir():
            first = script.read_text(encoding="utf-8").splitlines()[0]
            if "python" in first:
                self.assertEqual(first, "#!/usr/bin/python3 -I", script.name)
        packaged = (REPO_ROOT / "scripts" / "build_debs.py").read_text(encoding="utf-8")
        self.assertEqual(packaged.count('"#!/usr/bin/python3 -I\\n'), 2)
        self.assertEqual(packaged.count('"#!/usr/bin/env python3\\n'), 0)

        with tempfile.TemporaryDirectory() as home:
            site = Path(home, ".local/lib", f"python{sys.version_info[0]}.{sys.version_info[1]}", "site-packages")
            site.mkdir(parents=True)
            (site / "usercustomize.py").write_text("print('INVASOR')\n")
            env = {**os.environ, "HOME": home, "PYTHONPATH": str(site), "NO_AT_BRIDGE": "1"}
            env.pop("PYTHONNOUSERSITE", None)
            res = subprocess.run(
                [str(REPO_ROOT / "bin" / "mint-security-dialog"), "--help"],
                env=env, capture_output=True, text=True, timeout=60,
            )  # fmt: skip
        self.assertNotIn("INVASOR", res.stdout + res.stderr)
        self.assertIn("usage", (res.stdout + res.stderr).lower())

    def test_network_libraries_are_loaded_only_when_needed(self) -> None:
        code = "import sys, mintsec.services.catalog; print([m for m in ('ssl', 'http.client', 'asyncio') if m in sys.modules])"
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "PYTHONNOUSERSITE": "1"}
        res = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.stdout.strip(), "[]", res.stderr)

    def test_watching_documents_costs_little(self) -> None:
        """Baixar ou gerar muitos arquivos não pode disparar a procura contínua por um programa."""
        with tempfile.TemporaryDirectory() as tmp:
            watcher = DocumentWatcher(lambda _report: self.fail("trabalho normal não é ataque"))
            self.addCleanup(watcher.stop)
            watcher.start([tmp])
            self.assertTrue(watcher.ready.wait(5))
            thread = next(t for t in threading.enumerate() if t is watcher._watch)
            clock = time.pthread_getcpuclockid(thread.ident)
            idle = time.clock_gettime(clock)
            time.sleep(0.5)
            self.assertLess(time.clock_gettime(clock) - idle, 0.02, "parada, não gasta nada")
            for index in range(300):
                Path(tmp, f"c{index}.c9r").write_bytes(os.urandom(5000))
                Path(tmp, f"t{index}.py").write_text("def f(x):\n    return x\n" * 40)
            time.sleep(1.5)
            self.assertLess(time.clock_gettime(clock) - idle, 0.4)


if __name__ == "__main__":
    unittest.main()
