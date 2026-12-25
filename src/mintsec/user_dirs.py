"""Pastas pessoais do usuário no idioma e no local em que ele as mantém."""

from __future__ import annotations

import os
import re
from pathlib import Path

_LINE_RE = re.compile(r'^\s*XDG_([A-Z]+)_DIR\s*=\s*"(.*)"\s*$')
_FALLBACKS: dict[str, tuple[str, ...]] = {
    "DESKTOP": ("Desktop", "Área de Trabalho", "Área de trabalho"),
    "DOWNLOAD": ("Downloads",),
    "DOCUMENTS": ("Documents", "Documentos"),
    "PICTURES": ("Pictures", "Imagens"),
    "VIDEOS": ("Videos", "Vídeos"),
    "MUSIC": ("Music", "Músicas"),
}


def _configured_dirs(home: Path) -> dict[str, Path]:
    config_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    config = Path(config_home) if config_home else home / ".config"
    try:
        text = (config / "user-dirs.dirs").read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return {}
    found: dict[str, Path] = {}
    for line in text.splitlines():
        match = _LINE_RE.match(line)
        if match is None:
            continue
        raw = re.sub(r"\\(.)", r"\1", match.group(2))
        if raw == "$HOME" or raw.startswith("$HOME/"):
            path = home / raw[len("$HOME") :].lstrip("/")
        elif raw.startswith("/"):
            path = Path(raw)
        else:
            continue
        if path != home:  # apontar para a própria pasta pessoal é como o XDG desativa a entrada
            found[match.group(1)] = path
    return found


def user_dirs(*kinds: str, home: Path | None = None) -> list[Path]:
    """Pastas existentes dos tipos pedidos (DESKTOP, DOWNLOAD...), sem repetir a mesma pasta.

    Inclui os nomes usuais em inglês e português além do configurado: trocar o idioma do
    sistema costuma deixar as duas pastas em uso.
    """
    base = home or Path.home()
    configured = _configured_dirs(base)
    result: list[Path] = []
    seen: set[str] = set()
    for kind in kinds:
        candidates = [configured[kind]] if kind in configured else []
        candidates += [base / name for name in _FALLBACKS.get(kind, ())]
        for path in candidates:
            real = os.path.realpath(path)
            if real not in seen and path.is_dir():
                seen.add(real)
                result.append(path)
    return result
