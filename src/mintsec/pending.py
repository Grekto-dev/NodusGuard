"""Armazenamento leve de pendências abertas independente do histórico SQLite."""

from __future__ import annotations

import fcntl
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from mintsec.contracts import PendingDecision, atomic_write_json, ensure_private_dir, read_json_safe, xdg_dir
from mintsec.formatting import now_iso


def new_decision(**fields: Any) -> PendingDecision:
    return PendingDecision(pending_id=str(uuid.uuid4()), created_at=now_iso(), **fields)


class PendingStore:
    """Gerencia pendências abertas em JSON atômico para o painel e o agente."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (xdg_dir("XDG_STATE_HOME", ".local/state") / "pending.json")
        self._lock = threading.RLock()
        self._cached_sig: tuple[int, int] | None = None
        self._cached_items: list[dict[str, Any]] | None = None

    def _file_sig(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    @contextmanager
    def _exclusive(self) -> Iterator[list[PendingDecision]]:
        """Entrega as pendências para alterar, sem que outra thread ou processo as altere junto."""
        with self._lock:
            ensure_private_dir(self.path.parent, 0o700)
            with self.path.with_name(f".{self.path.name}.lock").open("a") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                self._cached_sig = None  # relê do disco: outro processo pode ter gravado
                yield self._load_all()

    def _load_all(self) -> list[PendingDecision]:
        with self._lock:
            sig = self._file_sig()
            if sig is None:
                self._cached_sig = None
                self._cached_items = None
                return []
            if self._cached_sig == sig and self._cached_items is not None:
                return [PendingDecision.from_dict(item) for item in self._cached_items]
        raw = read_json_safe(self.path, default={"version": 1, "items": []})
        raw_items = raw.get("items", [])
        decisions = []
        for item in raw_items if isinstance(raw_items, list) else []:
            try:
                decisions.append(PendingDecision.from_dict(item))
            except (KeyError, TypeError, ValueError):
                continue  # um item estragado não pode esconder os demais
        with self._lock:
            self._cached_sig = self._file_sig()
            self._cached_items = [d.to_dict() for d in decisions] if self._cached_sig is not None else None
        return decisions

    def _save_all(self, items: list[PendingDecision]) -> None:
        serialized = [item.to_dict() for item in items]
        payload = {
            "version": 1,
            "updated_at": now_iso(),
            "items": serialized,
        }
        atomic_write_json(self.path, payload, mode=0o600)
        with self._lock:
            self._cached_sig = self._file_sig()
            self._cached_items = serialized if self._cached_sig is not None else None

    def add(self, decision: PendingDecision, group_repeated: bool = True) -> PendingDecision:
        """Adiciona uma pendência ou agrupa repetição aberta do mesmo aplicativo."""
        return self.add_all([decision], group_repeated=group_repeated)[0]

    def add_all(self, decisions: list[PendingDecision], *, group_repeated: bool = True) -> list[PendingDecision]:
        """Adiciona várias pendências numa gravação só."""
        with self._exclusive() as items:
            added = [self._merge_or_append(items, decision, group_repeated) for decision in decisions]
            self._save_all(items)
            return added

    @staticmethod
    def _merge_or_append(
        items: list[PendingDecision], decision: PendingDecision, group_repeated: bool
    ) -> PendingDecision:
        if group_repeated and decision.app_name:
            for existing in items:
                if (
                    existing.status == "open"
                    and existing.kind == decision.kind
                    and existing.module_id == decision.module_id
                    and existing.app_name == decision.app_name
                ):
                    existing.occurrences += 1
                    existing.evidence = decision.evidence
                    existing.summary = decision.summary
                    existing.fan_q_overflow = existing.fan_q_overflow or decision.fan_q_overflow
                    for path in decision.affected_paths:
                        if path not in existing.affected_paths:
                            existing.affected_paths.append(path)
                            existing.metadata.pop("notified", None)  # arquivo novo, aviso novo
                    for key, value in decision.metadata.items():
                        old = existing.metadata.get(key)
                        both = isinstance(value, dict) and isinstance(old, dict)
                        existing.metadata[key] = {**old, **value} if both else value
                    return existing
        items.append(decision)
        return decision

    def create(
        self,
        *,
        kind: str,
        module_id: str,
        title: str,
        summary: str,
        evidence: str,
        app_name: str = "",
        fan_q_overflow: bool = False,
        affected_paths: list[str] | None = None,
        actions: list[str] | None = None,
        incident_id: str | None = None,
        metadata: dict | None = None,
        group_repeated: bool = True,
    ) -> PendingDecision:
        """Cria e persiste uma nova decisão pendente."""
        decision = new_decision(
            kind=kind,
            module_id=module_id,
            app_name=app_name,
            title=title,
            summary=summary,
            evidence=evidence,
            fan_q_overflow=fan_q_overflow,
            affected_paths=list(affected_paths or []),
            actions=list(actions or []),
            incident_id=incident_id,
            metadata=dict(metadata or {}),
        )
        return self.add(decision, group_repeated=group_repeated)

    def list_open(self) -> list[PendingDecision]:
        """Retorna todas as pendências ainda em aberto."""
        return [item for item in self._load_all() if item.status == "open"]

    def list_all(self) -> list[PendingDecision]:
        """Retorna todas as pendências registradas."""
        return self._load_all()

    def get(self, pending_id: str) -> PendingDecision | None:
        """Busca uma pendência específica pelo identificador."""
        for item in self._load_all():
            if item.pending_id == pending_id:
                return item
        return None

    def resolve(self, pending_id: str, resolution: str = "resolved") -> PendingDecision | None:
        """Marca uma pendência como resolvida ou dispensada."""
        def _close(item: PendingDecision) -> None:
            item.status = resolution

        return self._change(pending_id, _close)

    def update(self, pending_id: str, change: Callable[[PendingDecision], None]) -> PendingDecision | None:
        """Altera uma pendência aberta sem que outra thread ou processo a altere junto."""
        return self._change(pending_id, change)

    def _change(self, pending_id: str, change: Callable[[PendingDecision], None]) -> PendingDecision | None:
        with self._exclusive() as items:
            for item in items:
                if item.pending_id == pending_id:
                    change(item)
                    self._save_all(items)
                    return item
            return None

    def settle_path(self, pending_id: str, path: str, *, resolution: str) -> PendingDecision | None:
        """Encerra só um arquivo; a pendência continua aberta enquanto houver outros."""

        def _settle(item: PendingDecision) -> None:
            item.affected_paths = [p for p in item.affected_paths if p != path]
            if not item.affected_paths:
                item.affected_paths = [path]  # mantém no registro de que arquivo se tratava
                item.status = resolution

        return self._change(pending_id, _settle)

    def mark_notified(self, pending_id: str, paths: list[str]) -> None:
        """Marca o aviso como dado, a menos que outro arquivo tenha entrado nesse meio-tempo."""

        def _mark(item: PendingDecision) -> None:
            if set(item.affected_paths) <= set(paths):
                item.metadata["notified"] = True

        self._change(pending_id, _mark)

    def count_open(self) -> int:
        """Conta pendências abertas sem alocar objetos PendingDecision em hit de cache."""
        with self._lock:
            sig = self._file_sig()
            if sig is None:
                self._cached_sig = None
                self._cached_items = None
                return 0
            if self._cached_sig == sig and self._cached_items is not None:
                return sum(1 for item in self._cached_items if item.get("status", "open") == "open")
        return len(self.list_open())

    def group_by_app(self) -> dict[str, list[PendingDecision]]:
        """Agrupa pendências abertas por aplicativo para exibição na tela Atividade."""
        grouped: dict[str, list[PendingDecision]] = {}
        for item in self.list_open():
            key = item.app_name or item.module_id
            grouped.setdefault(key, []).append(item)
        return grouped
