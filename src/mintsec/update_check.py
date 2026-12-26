"""Consulta diária à página de releases do NodusGuard. Só avisa: nunca baixa nem instala."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

import mintsec
from mintsec.contracts import atomic_write_json, read_json_safe, xdg_dir
from mintsec.formatting import now_iso, parse_timestamp

RELEASES_PAGE = "https://github.com/Grekto-dev/NodusGuard/releases"
_LATEST_API = "https://api.github.com/repos/Grekto-dev/NodusGuard/releases/latest"
_CHECK_INTERVAL = timedelta(hours=24)
_MAX_RESPONSE_BYTES = 1_000_000
_VERSION_RE = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")


def _parse_version(text: Any) -> tuple[int, int, int] | None:
    match = _VERSION_RE.match(str(text or "").strip())
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _fetch_latest() -> dict[str, Any]:
    import urllib.request  # só quando há rede a usar: carrega vários MB

    request = urllib.request.Request(
        _LATEST_API, headers={"Accept": "application/vnd.github+json", "User-Agent": "NodusGuard"}
    )
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - endereço fixo https
        return json.loads(response.read(_MAX_RESPONSE_BYTES))


class UpdateChecker:
    """Guarda a última versão publicada e diz se ela é mais nova que a instalada."""

    def __init__(self, state_path: Path | None = None, *, fetch: Callable[[], dict[str, Any]] = _fetch_latest) -> None:
        self.state_path = state_path or (xdg_dir("XDG_DATA_HOME", ".local/share") / "app_update.json")
        self._fetch = fetch

    def is_due(self, *, now: datetime | None = None) -> bool:
        checked = parse_timestamp(read_json_safe(self.state_path, default={}).get("checked_at"))
        now = now or datetime.now().astimezone()
        return checked is None or checked > now or now - checked >= _CHECK_INTERVAL

    def check(self) -> str | None:
        """Consulta o GitHub e devolve a versão nova, se houver."""
        latest = _parse_version(self._fetch().get("tag_name"))
        if latest is None:
            raise ValueError("Resposta inesperada ao consultar a versão mais recente.")
        atomic_write_json(
            self.state_path, {"checked_at": now_iso(), "latest": ".".join(map(str, latest))}, mode=0o600
        )
        return self.available()

    def available(self) -> str | None:
        latest = _parse_version(read_json_safe(self.state_path, default={}).get("latest"))
        current = _parse_version(mintsec.__version__)
        if latest is None or current is None or latest <= current:
            return None
        return ".".join(map(str, latest))
