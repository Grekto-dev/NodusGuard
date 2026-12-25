"""Módulo 3: Ransomware e recuperação (Timeshift, restic e incidentes)."""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import tempfile
import threading
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from mintsec.contracts import (
    ModuleManifest,
    ModuleState,
    ModuleStatus,
    atomic_write_json,
    read_json_safe,
    xdg_dir,
)
from mintsec.formatting import format_bytes, now_iso, parse_timestamp
from mintsec.incident import IncidentManager, PreservedItem
from mintsec.restic_repo import (
    RETENTION_POLICIES,
    BackupCancelled,
    BackupError,
    DestinationUnavailable,
    ResticRepository,
    SourceSelection,
    SpaceEstimate,
    SpaceLimitReached,
    WrongPassword,
    is_remote,
    literal_pattern,
    public_name,
    space_allowance,
)
from mintsec.runner import SubprocessRunner
from mintsec.secret_store import SecretStore
from mintsec.services.base import ModuleService
from mintsec.user_dirs import user_dirs

VALID_REPO_TYPES = {"local", "removable_offline", "append_only_remote"}
DEFAULT_LIMIT_GB = 20
_SAMPLE_FILES = 20
_SAMPLE_FILE_BYTES = 5 * 1024**2
_SNAPSHOT_ID_RE = re.compile(r"^[0-9a-fA-F]{6,64}$")


def _validate_repo_path(repo_path: str) -> str:
    clean = str(repo_path).strip()
    if not clean or clean.startswith("-") or "\r" in clean or "\n" in clean or "\0" in clean:
        raise ValueError(f"Caminho de repositório restic inválido: {repo_path}")
    return clean


def _validate_source_path(raw: Any) -> str:
    path = str(raw)
    if not path.startswith("/") or "\0" in path or "\n" in path or ".." in Path(path).parts:
        raise ValueError(f"Pasta inválida para as cópias: {raw}")
    return path


def _mount_point(path: str) -> str:
    current = os.path.realpath(path)
    while not os.path.ismount(current):
        current = os.path.dirname(current)
    return current


def _is_empty_dir(path: str) -> bool:
    try:
        with os.scandir(path) as entries:
            return next(entries, None) is None
    except NotADirectoryError:
        return False


def _validate_snapshot_id(snapshot_id: str) -> str:
    clean = str(snapshot_id).strip()
    if clean != "latest" and not _SNAPSHOT_ID_RE.match(clean):
        raise ValueError(f"Identificador de instantâneo restic inválido: {snapshot_id}")
    return clean


@dataclass
class TimeshiftSnapshot:
    """Ponto de restauração do sistema identificado no Timeshift."""

    name: str
    created_at: str
    tags: str
    comments: str
    mode: str  # 'btrfs' | 'rsync'

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResticSnapshot:
    """Instantâneo cifrado de arquivos pessoais em repositório restic."""

    snapshot_id: str
    short_id: str
    created_at: str
    paths: list[str]
    hostname: str = ""
    ours: bool = True  # feita pelo NodusGuard neste computador

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RecoveryService(ModuleService):
    """Gerencia pontos do sistema Timeshift, cópias cifradas restic e restauração segura."""

    def __init__(
        self,
        *,
        manifest: ModuleManifest,
        config_store: Any,
        pending_store: Any,
        history_store: Any,
        incident_manager: IncidentManager | None = None,
        package_inspector: Any = None,
        runner: Any = None,
        authorizer: Any = None,
        data_dir: Path | None = None,
        timeshift_conf_path: Path | None = None,
    ) -> None:
        super().__init__(
            manifest=manifest,
            config_store=config_store,
            pending_store=pending_store,
            history_store=history_store,
            package_inspector=package_inspector,
            runner=runner,
            authorizer=authorizer,
        )
        self.data_dir = data_dir or xdg_dir("XDG_DATA_HOME", ".local/share")
        self.state_path = self.data_dir / "recovery_state.json"
        self.timeshift_conf_path = timeshift_conf_path or Path("/etc/timeshift/timeshift.json")
        self.incident_manager = incident_manager or IncidentManager()
        self.secrets = SecretStore()
        self._state_lock = threading.RLock()
        self._backup_lock = threading.Lock()

    def _load_state(self) -> dict[str, Any]:
        defaults = {
            "enabled": False,
            "repo_path": "",
            "repo_type": "removable_offline",
            "initialized": False,
            "include_paths": [],
            "schedule_days": 7,
            "limit_gb": DEFAULT_LIMIT_GB,  # 0 = sem limite além do espaço livre
            "retention": "balanced",
            "skip_rebuildable": True,
            "max_file_mb": 0,
            "password_saved": False,
            "writing": False,  # verdadeiro só durante uma cópia; se sobrar, ela foi interrompida
            "source_mounts": {},  # pasta -> ponto de montagem, na última cópia completa
            "last_complete_id": None,
            "last_backup_at": None,
            "last_backup_stats": None,
            "last_restore_test_at": None,
            "last_restore_test_result": None,
        }
        saved = read_json_safe(self.state_path, default={})
        # Estados gravados por versões anteriores não têm todas as opções
        return {**defaults, **(saved if isinstance(saved, dict) else {})}

    def _save_state(self, data: dict[str, Any]) -> None:
        atomic_write_json(self.state_path, data, mode=0o600)

    def _update_state(self, **changes: Any) -> dict[str, Any]:
        """Altera só os campos indicados: uma cópia longa não pode desfazer ajustes feitos no meio."""
        with self._state_lock:
            state = {**self._load_state(), **changes}
            self._save_state(state)
            return state

    def _inspect_timeshift(self) -> dict[str, Any]:
        ts_info = self.package_inspector.inspect_package("timeshift", binaries=["timeshift"])
        mode = "desconhecido"
        configured = False
        if self.timeshift_conf_path.exists():
            try:
                raw = json.loads(self.timeshift_conf_path.read_text(encoding="utf-8"))
                configured = True
                mode = "btrfs" if raw.get("btrfs_mode", "false") == "true" else "rsync"
            except Exception:
                pass

        snapshots: list[TimeshiftSnapshot] = []
        ts_bin = self.runner.which("timeshift")
        # timeshift --list exige root no host real; evita subprocesso fadado a erro sem elevação
        if ts_bin and ts_info.installed and not (isinstance(self.runner, SubprocessRunner) and os.geteuid() != 0):
            res = self.runner.run([ts_bin, "--list"], timeout=10.0)
            if res.returncode == 0:
                snapshots = self._parse_timeshift_list(res.stdout, mode)

        return {
            "installed": ts_info.installed,
            "version": ts_info.version,
            "origin": ts_info.origin,
            "configured": configured,
            "mode": mode,
            "snapshots": [s.to_dict() for s in snapshots],
        }

    @staticmethod
    def _parse_timeshift_list(output: str, mode: str) -> list[TimeshiftSnapshot]:
        snapshots: list[TimeshiftSnapshot] = []
        pattern = re.compile(r"^\d+\s+>\s+(\S+)\s+(\S+)\s*(.*)$")
        for line in output.splitlines():
            match = pattern.match(line.strip())
            if not match:
                continue
            name, tags, comments = match.groups()
            snapshots.append(
                TimeshiftSnapshot(
                    name=name,
                    created_at=name,
                    tags=tags,
                    comments=comments.strip(),
                    mode=mode,
                )
            )
        return snapshots

    def is_backup_overdue(self, state_data: dict[str, Any] | None = None) -> bool:
        """Indica se a última cópia ultrapassou a agenda configurada."""
        data = state_data or self._load_state()
        repo_path = str(data.get("repo_path", "")).strip()
        if not repo_path:
            return True
        last_dt = parse_timestamp(data.get("last_backup_at"))
        if last_dt is None:
            return True
        schedule_days = max(1, int(data.get("schedule_days", 7)))
        elapsed_days = (datetime.now().astimezone() - last_dt).total_seconds() / 86400.0
        # Data no futuro: o relógio esteve errado e não pode suspender as cópias até lá
        return elapsed_days > schedule_days or elapsed_days < -1

    def query_status(self) -> ModuleStatus:
        timeshift_data = self._inspect_timeshift()
        restic_info = self.package_inspector.inspect_package("restic", binaries=["restic"])
        state_data = self._load_state()
        repo_path = str(state_data.get("repo_path", "")).strip()
        needs_setup = not bool(repo_path)

        installed_any = timeshift_data["installed"] or restic_info.installed
        if not installed_any:
            return self.build_status(
                state=ModuleState.AUSENTE,
                installed_version=None,
                package_origin="Não instalado",
                mode_summary="Timeshift e restic não instalados",
                evidence="Pacotes timeshift e restic ausentes.",
                needs_setup=True,
                details={
                    "timeshift": timeshift_data,
                    "restic": {
                        "installed": False,
                        "version": None,
                        "origin": "Não instalado",
                        "config": state_data,
                    },
                },
            )

        version_parts = []
        if timeshift_data["installed"]:
            version_parts.append(f"Timeshift {timeshift_data['version']}")
        if restic_info.installed:
            version_parts.append(f"restic {restic_info.version}")
        combined_version = " · ".join(version_parts)
        origin = restic_info.origin if restic_info.installed else timeshift_data["origin"]

        enabled = bool(state_data.get("enabled", False)) or self._module_enabled_flag(False)
        if not enabled and needs_setup:
            mod_state = ModuleState.DESATIVADO
            mode_summary = "Cópia pessoal ainda precisa de destino"
            evidence = "Escolha o destino das cópias pessoais em Recuperação."
        elif not enabled:
            mod_state = ModuleState.DESATIVADO
            mode_summary = "Cópias automáticas desativadas pelo usuário"
            evidence = "Repositório configurado, rotina automática desabilitada."
        elif not restic_info.installed:
            mod_state = ModuleState.DEGRADADO
            mode_summary = "Timeshift presente, restic ausente"
            evidence = "Instale o pacote restic para habilitar cópias pessoais cifradas."
        elif needs_setup:
            mod_state = ModuleState.DEGRADADO
            mode_summary = "Configurar destino de cópia"
            evidence = "Nenhum destino configurado para as cópias pessoais."
        elif not state_data.get("password_saved"):
            mod_state = ModuleState.DEGRADADO
            mode_summary = "Cópias automáticas sem senha guardada"
            evidence = "Ligue as cópias automáticas em Recuperação para informar a senha."
        elif self.is_backup_overdue(state_data):
            mod_state = ModuleState.DEGRADADO
            mode_summary = "Cópia pessoal atrasada"
            evidence = "Última cópia fora do intervalo da agenda configurada."
        else:
            mod_state = ModuleState.ATIVO
            mode_summary = f"Cópia restic em dia ({state_data.get('repo_type')})"
            evidence = "Cópia pessoal recente disponível para restauração."

        return self.build_status(
            state=mod_state,
            installed_version=combined_version,
            package_origin=origin,
            mode_summary=mode_summary,
            evidence=evidence,
            last_confirmed_at=state_data.get("last_backup_at"),
            degraded_reason=evidence if mod_state == ModuleState.DEGRADADO else None,
            needs_setup=needs_setup,
            details={
                "timeshift": timeshift_data,
                "restic": {
                    "installed": restic_info.installed,
                    "version": restic_info.version,
                    "origin": restic_info.origin,
                    "config": state_data,
                    "overdue": self.is_backup_overdue(state_data),
                },
            },
        )

    def configure(self, **options: Any) -> ModuleStatus:
        state_data = self._load_state()
        before = dict(state_data)
        if "repo_path" in options:
            raw_repo = str(options["repo_path"]).strip()
            state_data["repo_path"] = _validate_repo_path(raw_repo) if raw_repo else ""
        if "repo_type" in options:
            rtype = str(options["repo_type"])
            if rtype not in VALID_REPO_TYPES:
                raise ValueError(f"Tipo de destino inválido: {rtype}")
            state_data["repo_type"] = rtype
        if "include_paths" in options:
            state_data["include_paths"] = [_validate_source_path(p) for p in options["include_paths"]]
        for key, minimum in (("schedule_days", 1), ("limit_gb", 0), ("max_file_mb", 0)):
            if key in options:
                state_data[key] = max(minimum, int(options[key]))
        if "skip_rebuildable" in options:
            state_data["skip_rebuildable"] = bool(options["skip_rebuildable"])
        if "retention" in options:
            if options["retention"] not in RETENTION_POLICIES:
                raise ValueError(f"Política de cópias inválida: {options['retention']}")
            state_data["retention"] = options["retention"]
        if state_data["repo_path"] != before["repo_path"]:
            # Outro destino é outro repositório: nada do anterior vale para ele
            if before.get("password_saved"):
                self.secrets.forget(before["repo_path"])
            state_data.update(
                initialized=False,
                writing=False,
                source_mounts={},
                last_complete_id=None,
                password_saved=False,
                last_backup_at=None,
                last_backup_stats=None,
                last_restore_test_at=None,
                last_restore_test_result=None,
            )
        self._update_state(**{key: value for key, value in state_data.items() if before.get(key) != value})
        self.record_event(
            action="Política de cópias atualizada",
            reason=f"Destino {public_name(state_data['repo_path']) or 'não definido'} ({state_data.get('repo_type')}).",
            confirmation_state="confirmed",
            actor="user",
            reversible=True,
        )
        return self.query_status()

    def enable(self, **options: Any) -> ModuleStatus:
        if options:
            self.configure(**options)
        self._update_state(enabled=True)
        self._set_module_enabled_flag(True)
        self.record_event(
            action="Proteção de cópias habilitada",
            reason="Agenda e política de recuperação ativadas.",
            confirmation_state="confirmed",
            actor="user",
            reversible=True,
        )
        return self.query_status()

    def disable(self, *, revert_suite_changes: bool = False) -> ModuleStatus:
        # Preservar sempre as cópias existentes e histórico do repositório!
        self._update_state(enabled=False, **({"schedule_days": 7} if revert_suite_changes else {}))
        self._set_module_enabled_flag(False)
        self.record_event(
            action="Agendamento de cópias desativado",
            reason="Cópias existentes no repositório foram preservadas.",
            confirmation_state="confirmed",
            actor="user",
        )
        return self.query_status()

    def _require_restic(self) -> tuple[str, dict[str, Any]]:
        restic_bin = self.runner.which("restic")
        if not restic_bin:
            raise FileNotFoundError("Binário restic não encontrado no sistema.")
        state_data = self._load_state()
        raw_repo = str(state_data.get("repo_path", "")).strip()
        if not raw_repo:
            raise ValueError("Configure o destino do repositório restic antes de executar esta operação.")
        state_data["repo_path"] = _validate_repo_path(raw_repo)
        return restic_bin, state_data

    def _repository(self, password: str) -> ResticRepository:
        restic_bin, state_data = self._require_restic()
        return ResticRepository(
            runner=self.runner,
            binary=restic_bin,
            repo=state_data["repo_path"],
            password=password,
            append_only=not self._can_delete(),
        )

    # --- Origem, espaço e senha ---

    def default_sources(self) -> list[str]:
        return [str(p) for p in user_dirs("DOCUMENTS", "DESKTOP", "PICTURES")]

    def source_paths(self) -> list[str]:
        """Pastas que entram na cópia: as escolhidas ou, sem escolha, os documentos do usuário."""
        chosen = self._load_state().get("include_paths") or self.default_sources()
        return [p for p in chosen if os.path.exists(p)]

    def missing_sources(self) -> list[str]:
        """Pastas que deveriam entrar na cópia, mas sumiram ou estão num disco desconectado."""
        state = self._load_state()
        mounts = state["source_mounts"]
        expected = state["include_paths"] or list(dict.fromkeys([*self.default_sources(), *mounts]))
        missing = []
        for path in expected:
            if not os.path.exists(path):
                missing.append(path)
            elif path in mounts and mounts[path] != _mount_point(path) and _is_empty_dir(path):
                missing.append(path)  # sobrou só o ponto de montagem
        return missing

    def _selection(self) -> SourceSelection:
        state = self._load_state()
        missing = set(self.missing_sources())
        # O restic guardaria só o link de uma pasta que aponta para outro disco, não o conteúdo
        paths = list(dict.fromkeys(os.path.realpath(p) for p in self.source_paths() if p not in missing))
        if not paths:
            raise BackupError("Nenhuma das pastas escolhidas para a cópia existe.")
        return SourceSelection(
            paths=paths,
            skip_rebuildable=bool(state["skip_rebuildable"]),
            max_file_bytes=int(state["max_file_mb"] or 0) * 1024**2,
            # Copiar o próprio repositório o faria crescer a cada cópia
            excluded=[] if is_remote(state["repo_path"]) else [os.path.realpath(state["repo_path"])],
        )

    def _limit_bytes(self) -> int | None:
        limit = int(self._load_state().get("limit_gb") or 0)
        return limit * 1024**3 if limit > 0 else None

    def _can_delete(self) -> bool:
        return self._load_state()["repo_type"] != "append_only_remote"

    def current_config(self) -> dict[str, Any]:
        return self._load_state()

    def has_destination(self) -> bool:
        return bool(str(self._load_state().get("repo_path") or "").strip())

    def is_destination_ready(self) -> bool:
        """Destino configurado, conectado e já preparado para receber cópias."""
        repo = str(self._load_state().get("repo_path") or "")
        return bool(repo) and (is_remote(repo) or (Path(repo) / "config").is_file())

    def saved_password(self) -> str | None:
        state = self._load_state()
        return self.secrets.load(state["repo_path"]) if state.get("password_saved") else None

    def remember_password(self, password: str | None) -> None:
        """Guarda a senha no chaveiro para as cópias automáticas; None apaga a guardada."""
        repo = self._load_state()["repo_path"]
        if password is None:
            self.secrets.forget(repo)
        else:
            self.secrets.save(repo, password)
        self._update_state(password_saved=password is not None)

    def needs_new_repository(self) -> bool:
        """O destino ainda não foi preparado, em vez de estar só desconectado."""
        return not self._load_state().get("initialized") and not self.is_destination_ready()

    def prepare_destination(self, *, password: str) -> None:
        """Abre o destino com esta senha ou o cria, se ainda não existir."""
        repo = self._repository(password)
        if repo.is_prepared():
            try:
                repo.open()
                self._update_state(initialized=True)
                return
            except WrongPassword:
                raise
            except DestinationUnavailable:
                if not repo.remote or self._load_state().get("initialized"):
                    raise
        elif self._load_state().get("initialized"):
            repo.open()  # explica que o disco não está conectado
        self.init_repository(password=password)

    def init_repository(self, *, password: str) -> dict[str, Any]:
        """Prepara o destino escolhido para receber cópias cifradas."""
        repo = self._repository(password)
        repo.create()
        self._update_state(initialized=True)
        self.record_event(
            action="Repositório restic inicializado",
            reason=f"Destino {public_name(repo.repo)} preparado com cifra.",
            confirmation_state="confirmed",
            actor="user",
        )
        return {"ok": True, "repo_path": repo.repo}

    def estimate_backup(self, *, password: str, cancel_event: threading.Event | None = None) -> dict[str, Any]:
        """Calcula quanto a próxima cópia ocuparia, sem gravar nada."""
        repo = self._repository(password)
        compress = repo.open() >= 2
        return repo.estimate(
            self._selection(), limit=self._limit_bytes(), compress=compress, cancel_event=cancel_event
        ).to_dict()

    # --- Cópia ---

    def is_auto_backup_due(self) -> bool:
        """Cópia vencida, com destino conectado e senha guardada."""
        state = self._load_state()
        enabled = bool(state.get("enabled")) or self._module_enabled_flag(False)
        return (
            enabled
            and bool(state.get("password_saved"))
            and self.is_backup_overdue(state)
            and self.runner.which("restic") is not None
            and self.is_destination_ready()
        )

    def _make_room(
        self,
        repo: ResticRepository,
        estimate: SpaceEstimate,
        estimate_again: Callable[[], SpaceEstimate],
        *,
        cancel_event: threading.Event | None,
    ) -> None:
        """Apaga cópias antigas deste computador até a nova caber.

        A mais recente e a última completa são sempre mantidas.
        """
        # Restos de uma cópia interrompida saem antes de qualquer versão antiga do usuário
        repo.discard_unfinished()
        estimate = replace(estimate, used_bytes=repo.used_bytes(), free_bytes=repo.free_bytes())
        if estimate.fits:
            return
        everything = [str(item["id"]) for item in repo.snapshots()]
        ours = [str(item["id"]) for item in repo.snapshots(only_ours=True)] if self._can_delete() else []
        removable = [i for i in ours[:-1] if i != self._load_state()["last_complete_id"]]
        if removable:
            # Só apaga histórico se, sem ele, a cópia nova couber
            minimum = repo.bytes_needed_by(*(i for i in everything if i not in removable))
            freed = max(0, estimate.used_bytes - minimum)
            free = None if estimate.free_bytes is None else estimate.free_bytes + freed
            if not replace(estimate, used_bytes=minimum, free_bytes=free).fits:
                removable = []
        deleted = 0
        for snapshot_id in removable:
            if cancel_event is not None and cancel_event.is_set():
                raise BackupCancelled("Cópia cancelada.")
            total = estimate.used_bytes + estimate.added_bytes
            repo.delete(snapshot_id)
            deleted += 1
            # A cópia nova pode reaproveitar dados que só a apagada tinha: refaz a conta
            estimate = estimate_again()
            if estimate.fits:
                return
            if estimate.used_bytes + estimate.added_bytes >= total:
                break  # apagar não está ajudando
        allowed = space_allowance(estimate.used_bytes, estimate.free_bytes, estimate.limit_bytes) or 0
        message = (
            f"A cópia precisa de {format_bytes(estimate.added_bytes)}, mas só {format_bytes(allowed)} estão "
            "disponíveis dentro do limite. "
        )
        message += f"Nada foi gravado; cópias antigas apagadas: {deleted}." if deleted else "Nada foi gravado."
        raise SpaceLimitReached(message, needed=estimate.added_bytes, allowed=allowed)

    def backup_now(
        self,
        *,
        password: str,
        on_progress: Callable[[float], None] | None = None,
        cancel_event: threading.Event | None = None,
        initiated_by: str = "user",
    ) -> dict[str, Any]:
        """Copia as pastas escolhidas sem passar do limite de espaço do usuário."""
        actor = "suite" if initiated_by == "schedule" else "user"
        if not self._backup_lock.acquire(blocking=False):
            raise BackupError("Já há uma cópia em andamento.")
        try:
            repo = self._repository(password)
            compress = repo.open() >= 2
            if self._load_state()["writing"]:
                repo.discard_unfinished()  # o aplicativo foi fechado no meio da cópia anterior
            limit = self._limit_bytes()
            missing = self.missing_sources()
            sources = self._selection()

            def _estimate() -> SpaceEstimate:
                return repo.estimate(sources, limit=limit, compress=compress, cancel_event=cancel_event)

            estimate = _estimate()
            if estimate.files == 0:
                raise BackupError("Não há arquivos para copiar nas pastas escolhidas.")
            if not estimate.fits:
                self._make_room(repo, estimate, _estimate, cancel_event=cancel_event)
            self._update_state(writing=True)
            summary = repo.backup(
                sources,
                allowance=space_allowance(repo.used_bytes(), repo.free_bytes(), limit),
                compress=compress,
                on_progress=on_progress,
                cancel_event=cancel_event,
                background=initiated_by == "schedule",
            )
            completed_at = now_iso()
            partial = bool(summary["partial"] or missing)
            # A cópia já existe: falhar ao apagar as antigas não pode fazê-la parecer perdida
            self._update_state(last_backup_at=completed_at, initialized=True, writing=False)
            if not partial:
                mounts = {p: _mount_point(p) for p in self.source_paths()}
                self._update_state(last_complete_id=str(summary["snapshot_id"]), source_mounts=mounts)
            state = self._load_state()
            if self._can_delete():
                # Cópias incompletas em sequência não podem expulsar a última que tem tudo
                repo.apply_retention(state["retention"], keep={str(state["last_complete_id"])})
            stats = {
                "added_bytes": estimate.added_bytes,
                "used_bytes": repo.used_bytes(),
                "files": int(summary.get("total_files_processed") or 0),
                "source_bytes": int(summary.get("total_bytes_processed") or 0),
                "snapshots": len(repo.snapshots(only_ours=True)),
                "partial": partial,
                "missing": missing,
            }
        except Exception as exc:
            self.record_event(
                action="Falha na cópia pessoal", reason=str(exc), confirmation_state="failed", actor=actor
            )
            raise
        finally:
            self._backup_lock.release()

        self._update_state(last_backup_stats=stats)
        if missing:
            reason = f"Pastas não encontradas: {', '.join(missing)}"
        elif partial:
            reason = "Alguns arquivos não puderam ser lidos e ficaram fora da cópia."
        else:
            reason = f"Arquivos salvos em {public_name(repo.repo)}."
        self.record_event(
            action="Cópia pessoal concluída",
            reason=reason,
            confirmation_state="incomplete" if partial else "confirmed",
            actor=actor,
            evidence=f"Incluídos: {', '.join(sources.paths)}",
            details=stats,
        )
        return {"ok": True, "completed_at": completed_at, **stats}

    def delete_snapshot(self, snapshot_id: str, *, password: str) -> int:
        """Apaga uma cópia e devolve quantos bytes foram liberados."""
        clean_id = _validate_snapshot_id(snapshot_id)
        if clean_id == "latest":
            raise ValueError("Indique qual cópia apagar.")
        if not self._can_delete():
            raise BackupError("Este destino só aceita acréscimos: as cópias não podem ser apagadas daqui.")
        repo = self._repository(password)
        repo.open()
        before = repo.used_bytes()
        repo.delete(clean_id)
        used = repo.used_bytes()
        remaining = repo.snapshots(only_ours=True)
        stats = dict(self._load_state().get("last_backup_stats") or {})
        self._update_state(
            last_backup_stats={**stats, "used_bytes": used, "snapshots": len(remaining)},
            last_backup_at=str(remaining[-1]["time"]) if remaining else None,
        )
        self.record_event(
            action="Cópia apagada",
            reason=f"{format_bytes(max(0, before - used))} liberados no destino.",
            confirmation_state="confirmed",
            actor="user",
            evidence=f"Instantâneo {clean_id[:8]}",
        )
        return max(0, before - used)

    def list_snapshots(self, *, password: str) -> list[ResticSnapshot]:
        """Lista as cópias do destino, da mais antiga para a mais nova."""
        repo = self._repository(password)
        ours = {item["id"] for item in repo.snapshots(only_ours=True)}
        return [
            ResticSnapshot(
                snapshot_id=str(item["id"]),
                short_id=str(item.get("short_id", str(item["id"])[:8])),
                created_at=str(item["time"]),
                paths=list(item.get("paths") or []),
                hostname=str(item.get("hostname", "")),
                ours=item["id"] in ours,
            )
            for item in repo.snapshots()
        ]

    def latest_snapshot(self, *, password: str) -> ResticSnapshot:
        """Cópia mais recente deste computador ou, se não houver, de qualquer outro."""
        snapshots = self.list_snapshots(password=password)
        if not snapshots:
            raise BackupError("Nenhuma cópia disponível no destino.")
        return next((s for s in reversed(snapshots) if s.ours), snapshots[-1])

    def _snapshot_files(self, snapshot_id: str, *, password: str) -> list[tuple[str, int]]:
        res = self._repository(password).run("ls", "--json", _validate_snapshot_id(snapshot_id), timeout=600.0)
        if res.returncode != 0:
            raise BackupError(f"Falha ao listar arquivos do instantâneo: {res.stderr.strip()}")
        files: list[tuple[str, int]] = []
        for line in res.stdout.splitlines():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "file" and obj.get("path"):
                files.append((str(obj["path"]), int(obj.get("size") or 0)))
        return files

    def list_snapshot_files(self, snapshot_id: str, *, password: str) -> list[str]:
        """Lista arquivos contidos em um instantâneo específico."""
        return [path for path, _size in self._snapshot_files(snapshot_id, password=password)]

    def test_restore(self, *, password: str, sample_path: str | None = None) -> dict[str, Any]:
        """Confere a estrutura das cópias e restaura uma amostra pequena.

        Restaurar a cópia inteira ocuparia, em /tmp, o tamanho de todos os arquivos do usuário.
        """
        repo = self._repository(password)
        repo.open()
        check_res = repo.run("check", timeout=3600.0)
        if check_res.returncode != 0:
            result = f"Falha na verificação: {check_res.stderr.strip()}"
            self._update_state(last_restore_test_at=now_iso(), last_restore_test_result=result)
            raise BackupError(result)

        latest = self.latest_snapshot(password=password)
        if sample_path:
            sample = [sample_path]
        else:
            small = [
                path
                for path, size in self._snapshot_files(latest.snapshot_id, password=password)
                if 0 < size <= _SAMPLE_FILE_BYTES
            ]
            sample = random.sample(small, min(_SAMPLE_FILES, len(small)))
        if not sample:
            raise BackupError("A cópia não tem arquivos pequenos para testar a restauração.")

        with tempfile.TemporaryDirectory(prefix="mintsec-restore-test-") as tmpdir:
            res = repo.run(
                "restore",
                latest.snapshot_id,
                "--target",
                tmpdir,
                *(arg for path in sample for arg in ("--include", literal_pattern(path))),
                timeout=1800.0,
            )
            if res.returncode != 0:
                raise BackupError(f"Falha ao testar restauração: {res.stderr.strip()}")
            restored = [p for p in Path(tmpdir).rglob("*") if p.is_file()]
            if len(restored) < len(sample):
                raise BackupError(
                    f"Teste de restauração incompleto: {len(restored)} de {len(sample)} arquivo(s) voltaram."
                )
            for path in restored:
                path.read_bytes()

        tested_at = now_iso()
        result = f"Aprovado ({len(restored)} arquivo(s) conferido(s))"
        self._update_state(last_restore_test_at=tested_at, last_restore_test_result=result)
        self.record_event(
            action="Teste de restauração concluído",
            reason=result,
            confirmation_state="confirmed",
            actor="user",
            evidence=f"Instantâneo {latest.short_id}",
        )
        return {
            "ok": True,
            "tested_at": tested_at,
            "snapshot_id": latest.snapshot_id,
            "files_verified": len(restored),
            "result": result,
        }

    def restore_files(
        self,
        *,
        snapshot_id: str,
        paths: list[str],
        destination_dir: Path | None = None,
        password: str,
        overwrite_original: bool = False,
        incident_id: str | None = None,
        app_paused_or_stopped: bool = False,
        caller_uid: int | None = None,
        simulate_interrupt: bool = False,
    ) -> dict[str, Any]:
        """Restaura arquivos em outra pasta ou sobrescreve originais após preservar fora de $HOME."""
        if not paths:
            raise ValueError("Selecione ao menos um arquivo para restaurar.")
        clean_snap_id = _validate_snapshot_id(snapshot_id)
        for item_path in paths:
            raw_p = str(item_path)
            if not raw_p or "\r" in raw_p or "\n" in raw_p or "\0" in raw_p or ".." in Path(raw_p).parts:
                raise ValueError(f"Caminho inválido para restauração: {item_path}")
        repo = self._repository(password)
        includes = [arg for item_path in paths for arg in ("--include", literal_pattern(str(item_path)))]

        if not overwrite_original:
            if destination_dir is None:
                raise ValueError("Informe a pasta de destino para restauração separada.")
            dest = Path(destination_dir)
            dest.mkdir(parents=True, exist_ok=True)
            res = repo.run("restore", clean_snap_id, "--target", str(dest), *includes)
            if res.returncode != 0:
                raise RuntimeError(f"Falha ao restaurar arquivos: {res.stderr.strip()}")
            self.record_event(
                action="Arquivos restaurados em pasta separada",
                reason=f"Destino escolhido: {dest}",
                confirmation_state="confirmed",
                actor="user",
                evidence=f"Instantâneo {clean_snap_id[:8]} · {len(paths)} caminho(s)",
            )
            return {
                "ok": True,
                "mode": "separate_folder",
                "destination_dir": str(dest),
                "paths": paths,
            }

        # Sobrescrita durante incidente exige pausa/encerramento do aplicativo afetado + confirmação
        if not app_paused_or_stopped:
            raise PermissionError(
                "Para sobrescrever arquivos originais durante um incidente, confirme que o aplicativo "
                "está pausado ou encerrado."
            )
        if not incident_id:
            raise ValueError("Identificador do incidente é obrigatório para preservar originais antes da sobrescrita.")

        self.authorizer.require("org.mintsecurity.recovery.overwrite", caller_uid=caller_uid)

        preserved_items: list[PreservedItem] = []
        with tempfile.TemporaryDirectory(prefix="mintsec-stage-") as stage_dir:
            res = repo.run("restore", clean_snap_id, "--target", stage_dir, *includes)
            if res.returncode != 0:
                raise RuntimeError(f"Falha ao preparar versão restaurada: {res.stderr.strip()}")

            stage_root = Path(stage_dir)
            stage_root_res = stage_root.resolve()
            for orig_str in paths:
                orig_path = Path(orig_str)
                rel = orig_path.relative_to("/") if orig_path.is_absolute() else orig_path
                staged_file = stage_root / rel
                staged_res = staged_file.resolve()
                if not staged_res.is_relative_to(stage_root_res):
                    raise PermissionError(f"Caminho escapa do diretório de preparo: {orig_str}")
                if not staged_file.exists():
                    raise FileNotFoundError(f"Arquivo esperado ausente no estágio de restauração: {staged_file}")
                if orig_path.is_symlink():
                    raise PermissionError(f"Destino de restauração não pode ser symlink: {orig_path}")
                if orig_path.exists():
                    item = self.incident_manager.prepare_and_overwrite(
                        target_path=orig_path,
                        restored_source_path=staged_file,
                        incident_id=incident_id,
                        simulate_interrupt_after_preserve=simulate_interrupt,
                    )
                    preserved_items.append(item)
                else:
                    orig_path.parent.mkdir(parents=True, exist_ok=True)
                    fd, tmp_name = tempfile.mkstemp(prefix=".mintsec-restore-", suffix=".tmp", dir=str(orig_path.parent))
                    tmp_dest = Path(tmp_name)
                    try:
                        with staged_file.open("rb") as src_h, os.fdopen(fd, "wb") as dst_h:
                            shutil.copyfileobj(src_h, dst_h, length=65536)
                            dst_h.flush()
                            os.fsync(dst_h.fileno())
                        os.chmod(tmp_dest, 0o600)
                        os.replace(tmp_dest, orig_path)
                    except Exception:
                        tmp_dest.unlink(missing_ok=True)
                        raise

        self.record_event(
            action="Originais substituídos com preservação de incidente",
            reason=f"Versões anteriores preservadas fora de $HOME no incidente {incident_id}.",
            confirmation_state="confirmed",
            actor="user",
            evidence=f"{len(preserved_items)} arquivo(s) preservado(s)",
        )
        return {
            "ok": True,
            "mode": "overwrite_with_incident_preserve",
            "incident_id": incident_id,
            "preserved_items": [item.to_dict() for item in preserved_items],
        }
