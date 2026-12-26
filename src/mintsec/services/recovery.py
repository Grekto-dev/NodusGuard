"""Módulo 3: Ransomware e recuperação (Timeshift, restic e incidentes)."""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import stat
import tempfile
import threading
import time
from bisect import bisect_left
from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from mintsec.backup_plan import (
    FILE_TYPES,
    KEEP_PERIODS,
    MAX_EXCLUDED,
    MAX_ROOTS,
    PLAN_DEFAULTS,
    RETENTION_POLICIES,
    SourceSelection,
    UsageReport,
    analyze_usage,
    clean_pattern,
    is_inside,
    linked_folders_left_out,
    literal_pattern,
    mounts_inside,
    on_battery,
    recommended_limit_gb,
)
from mintsec.contracts import (
    ModuleManifest,
    ModuleState,
    ModuleStatus,
    atomic_write_json,
    read_json_safe,
    xdg_dir,
)
from mintsec.document_watch import MIN_DAMAGED
from mintsec.formatting import display_path, format_bytes, now_iso, parse_timestamp
from mintsec.incident import IncidentManager, PreservedItem
from mintsec.restic_repo import (
    PINNED_TAG,
    UNKNOWN_BYTE,
    BackupCancelled,
    BackupError,
    DestinationUnavailable,
    ResticRepository,
    SpaceEstimate,
    SpaceLimitReached,
    SuspiciousChanges,
    WrongPassword,
    disk_reserve,
    error_lines,
    folder_size,
    identity,
    is_disk_full,
    is_from_the_future,
    is_pinned,
    is_remote,
    last_line,
    name_tag,
    public_name,
    snapshot_name,
    space_allowance,
)
from mintsec.runner import SubprocessRunner
from mintsec.scrambled import became_scrambled, is_document
from mintsec.secret_store import SecretStore
from mintsec.services.base import ModuleService
from mintsec.user_dirs import user_dirs

VALID_REPO_TYPES = {"local", "removable_offline", "append_only_remote"}
_MAX_NAME_LENGTH = 60
_SAMPLE_FILES = 20
_SAMPLE_FILE_BYTES = 5 * 1024**2
_MIN_DAMAGED_SHARE = 3  # com metade dos documentos perdida, menos arquivos já bastam para interromper
_MAX_COMPARED_COPIES = 20
_MAX_GROWTH_BYTES = 2048  # o que um arquivo cifrado costuma ter a mais que o original
_MAX_INCLUDE_BYTES = 500_000  # o sistema limita o tamanho de uma linha de comando
_SNAPSHOT_ID_RE = re.compile(r"^[0-9a-fA-F]{6,64}$")


def _validate_repo_path(repo_path: str) -> str:
    clean = str(repo_path).strip()
    if not clean or clean.startswith("-") or "\r" in clean or "\n" in clean or "\0" in clean:
        raise ValueError(f"Caminho de repositório restic inválido: {repo_path}")
    return clean


def _validate_source_path(raw: Any) -> str:
    path = _validate_item_path(raw)
    if "\n" in path:
        raise ValueError(f"Pasta inválida para as cópias: {raw}")
    return path


def _validate_item_path(raw: Any) -> str:
    path = str(raw)
    if not path.startswith("/") or "\0" in path or ".." in Path(path).parts:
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


def _as_restic_shows(name: str) -> str:
    return re.sub(r"[\udc80-\udcff]", UNKNOWN_BYTE, name)


def _match_damaged(scrambled: dict[str, int], stored: dict[str, int]) -> list[str]:
    """Documentos de ``stored`` que se perderam, dados os arquivos embaralhados depois (caminho -> tamanho).

    Um ransomware pode gravar com outro nome e apagar o original. Na mesma pasta, cada arquivo novo
    embaralhado explica um documento sumido; em outra, só se o tamanho também bater.
    """
    shown = {_as_restic_shows(path): size for path, size in scrambled.items()}
    damaged = [path for path in stored if path in shown]
    new = {path: size for path, size in shown.items() if path not in stored}
    if not new:
        return damaged
    gone = [path for path in stored if path not in shown and UNKNOWN_BYTE not in path and not os.path.lexists(path)]
    by_folder = Counter(map(os.path.dirname, new))
    left = []
    for path in gone:
        if by_folder[os.path.dirname(path)] > 0:
            by_folder[os.path.dirname(path)] -= 1
            damaged.append(path)
        else:
            left.append(path)
    # Arquivos de programas ficam em pastas ocultas e mudam o tempo todo: bateriam por acaso
    sizes = sorted(size for path, size in new.items() if by_folder[os.path.dirname(path)] > 0 and "/." not in path)
    for path in sorted(left, key=stored.__getitem__):
        at = bisect_left(sizes, stored[path])
        if at < len(sizes) and sizes[at] <= stored[path] + _MAX_GROWTH_BYTES:
            sizes.pop(at)
            damaged.append(path)
    return damaged


def _came_back(stage: Path, path: str) -> bool:
    """O item pedido está entre os restaurados em ``stage``?"""
    current = stage
    for name in Path(path).parts[1:]:
        if UNKNOWN_BYTE in name and current.is_dir():
            name = next((entry for entry in os.listdir(current) if _as_restic_shows(entry) == name), name)
        current = current / name
    return os.path.lexists(current)


def _include_batches(paths: list[str]) -> list[list[str]]:
    """Argumentos ``--include`` divididos em chamadas que cabem na linha de comando."""
    batches: list[list[str]] = [[]]
    size = 0
    for path in paths:
        # "?" casa com um byte qualquer, inclusive o que não é UTF-8
        pattern = literal_pattern(path).replace(UNKNOWN_BYTE, "?")
        size += len(os.fsencode(pattern)) + len("--include") + 2
        if size > _MAX_INCLUDE_BYTES and batches[-1]:
            batches.append([])
            size = 0
        batches[-1] += ["--include", pattern]
    return batches


def _move_into(source: Path, target: Path) -> None:
    """Move o conteúdo de ``source`` para ``target``, juntando as pastas que já existirem."""
    for entry in list(os.scandir(source)):
        final = target / entry.name
        is_dir = entry.is_dir(follow_symlinks=False)
        if not is_dir:
            os.replace(entry.path, final)
            continue
        mode = stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode)
        os.chmod(entry.path, mode | 0o700)  # mover uma pasta exige poder escrever nela
        if final.is_dir() and not final.is_symlink():
            _move_into(Path(entry.path), final)
        else:
            os.rename(entry.path, final)
            os.chmod(final, mode)


def _remove_tree(folder: Path) -> None:
    for root, dirs, _files in os.walk(folder):
        for name in dirs:
            if not os.path.islink(os.path.join(root, name)):
                os.chmod(os.path.join(root, name), 0o700)
    shutil.rmtree(folder, ignore_errors=True)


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
    name: str = ""
    pinned: bool = False  # só sai se o usuário a soltar e apagar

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
            "mode": "recommended",  # "manual" assim que o usuário muda uma opção
            "saved_manual": None,  # escolhas manuais guardadas enquanto o modo recomendado vale
            **PLAN_DEFAULTS,
            "password_saved": False,
            "writing": False,  # verdadeiro só durante uma cópia; se sobrar, ela foi interrompida
            "source_mounts": {},  # pasta -> ponto de montagem, na última cópia completa
            "last_complete_id": None,
            "last_backup_at": None,
            "changes_accepted_at": None,  # até aqui, o usuário disse que as mudanças em massa são dele
            "last_backup_stats": None,
            "last_restore_test_at": None,
            "last_restore_test_result": None,
        }
        saved = read_json_safe(self.state_path, default={})
        if not isinstance(saved, dict):
            saved = {}
        if saved and "mode" not in saved:
            # Até a 0.4.0 não havia modos, e a cópia entrava em outros discos dentro das pastas
            chose = any(saved.get(key, value) != value for key, value in PLAN_DEFAULTS.items())
            saved = {"mode": "manual" if chose else "recommended", "cross_mounts": True, **saved}
        # Estados gravados por versões anteriores não têm todas as opções
        return {**defaults, **saved}

    def _save_state(self, data: dict[str, Any]) -> None:
        atomic_write_json(self.state_path, data, mode=0o600)

    def _update_state(self, **changes: Any) -> dict[str, Any]:
        """Altera só os campos indicados: uma cópia longa não pode desfazer ajustes feitos no meio."""
        with self._state_lock:
            state = {**self._load_state(), **changes}
            self._save_state(state)
            return state

    def _update_repo_state(self, repo_path: str, **changes: Any) -> None:
        """Grava o resultado de uma operação só se o destino ainda for o mesmo do início dela."""
        with self._state_lock:
            if self._load_state()["repo_path"] == repo_path:
                self._update_state(**changes)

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
        plan = self._validated_plan(options)
        if plan:
            if state_data["mode"] == "recommended":
                state_data.update(state_data["saved_manual"] or {})  # voltar ao manual não perde o que já foi escolhido
            state_data.update(plan, mode="manual")
            state_data["source_mounts"] = self._mounts_still_chosen(state_data)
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

    @staticmethod
    def _validated_plan(options: dict[str, Any]) -> dict[str, Any]:
        """Confere as opções de personalização recebidas e as devolve prontas para gravar."""
        plan = {key: options[key] for key in PLAN_DEFAULTS if key in options}
        for key, limit, validate in (
            ("include_paths", MAX_ROOTS, _validate_source_path),
            ("exclude_paths", MAX_EXCLUDED, _validate_item_path),
        ):
            if key in plan:
                plan[key] = list(dict.fromkeys(validate(p) for p in plan[key]))
                if len(plan[key]) > limit:
                    raise ValueError(f"Itens demais ({len(plan[key])}): escolha pastas inteiras, até {limit}.")
        for key, minimum, maximum in (
            ("schedule_days", 1, 365),
            ("limit_gb", 0, 1_000_000),
            ("reserve_gb", 0, 1_000_000),
            ("max_file_mb", 0, 1_000_000_000),
        ):
            if key in plan:
                plan[key] = min(maximum, max(minimum, int(plan[key])))
        for key in ("skip_rebuildable", "skip_hidden", "cross_mounts", "skip_on_battery"):
            if key in plan:
                plan[key] = bool(plan[key])
        if "exclude_patterns" in plan:
            plan["exclude_patterns"] = list(dict.fromkeys(clean_pattern(p) for p in plan["exclude_patterns"]))
        if "exclude_types" in plan:
            plan["exclude_types"] = [name for name in FILE_TYPES if name in plan["exclude_types"]]
        for key, allowed in (
            ("retention", (*RETENTION_POLICIES, "custom")),
            ("when_full", ("delete_oldest", "stop")),
            ("compression", ("max", "auto", "off")),
        ):
            if key in plan and plan[key] not in allowed:
                raise ValueError(f"Política de cópias inválida: {plan[key]}")
        if "keep" in plan:
            plan["keep"] = {period: min(999, max(0, int(plan["keep"].get(period, 0)))) for period in KEEP_PERIODS}
            if not any(plan["keep"].values()):
                raise ValueError("Mantenha pelo menos uma cópia.")
        return plan

    def use_recommended(self, *, cancel_event: threading.Event | None = None) -> None:
        """Aplica as opções recomendadas para os arquivos e o destino deste computador."""
        state = self._load_state()
        selection = SourceSelection(paths=[os.path.realpath(p) for p in self.default_sources()], cross_mounts=False)
        usage = analyze_usage(selection, cancel_event=cancel_event)
        if usage is None:
            raise BackupCancelled("Cálculo cancelado.")
        used, usable = self._destination_space()
        already_stored = used if state["last_complete_id"] else used + usage.total_bytes
        limit = recommended_limit_gb(usage.total_bytes, usable, needed_bytes=int(already_stored * 1.1))
        with self._state_lock:
            state = self._load_state()  # o cálculo demora, e as opções podem ter mudado
            changes: dict[str, Any] = {**PLAN_DEFAULTS, "limit_gb": limit, "mode": "recommended"}
            if state["mode"] == "manual":
                changes["saved_manual"] = {key: state[key] for key in PLAN_DEFAULTS}
            changes["source_mounts"] = self._mounts_still_chosen({**state, **changes})
            self._update_state(**changes)
        self._record_mode("Opções recomendadas aplicadas às cópias.")

    def use_manual(self) -> None:
        """Volta às últimas escolhas manuais ou, se não houver, parte das opções em uso."""
        if self._load_state()["mode"] == "manual":
            return
        self._update_state(mode="manual", **(self._load_state()["saved_manual"] or {}))
        self._update_state(source_mounts=self._mounts_still_chosen(self._load_state()))
        self._record_mode("Opções de cópia definidas pelo usuário.")

    def _mounts_still_chosen(self, state: dict[str, Any]) -> dict[str, str]:
        """Pastas da última cópia completa que continuam escolhidas; as demais podem sumir sem aviso."""
        chosen = state["include_paths"] or self.default_sources()
        roots = [*chosen, *(os.path.realpath(path) for path in chosen)]
        return {
            path: mount for path, mount in state["source_mounts"].items() if any(is_inside(path, root) for root in roots)
        }

    def _record_mode(self, reason: str) -> None:
        self.record_event(
            action="Política de cópias atualizada", reason=reason, confirmation_state="confirmed", actor="user"
        )

    def _destination_space(self) -> tuple[int, int | None]:
        """Espaço que as cópias já ocupam e quanto poderiam ocupar ao todo; None se não der para saber."""
        state = self._load_state()
        repo = str(state["repo_path"])
        if not repo or is_remote(repo):
            return int((state["last_backup_stats"] or {}).get("used_bytes") or 0), None
        folder = Path(repo)
        while not folder.is_dir() and folder != folder.parent:
            folder = folder.parent
        disk = shutil.disk_usage(folder)
        used = folder_size(Path(repo)) if self.is_destination_ready() else 0
        return used, max(0, disk.free - disk_reserve(disk.total)) + used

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
            reserve_bytes=int(state_data["reserve_gb"]) * 1024**3,
            limit_bytes=self._limit_bytes(),
        )

    def _open(self, password: str) -> tuple[ResticRepository, str | None]:
        """Repositório aberto e a compressão a usar nele; a versão 1 do formato não comprime."""
        repo = self._repository(password)
        version = repo.open()
        return repo, self._load_state()["compression"] if version >= 2 else None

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
        chosen = [*state["include_paths"], *(os.path.realpath(path) for path in state["include_paths"])]
        excluded = state["exclude_paths"]
        missing = []
        for path in dict.fromkeys([*(state["include_paths"] or self.default_sources()), *mounts]):
            if mounts.get(path) == path and path not in chosen and (
                not state["cross_mounts"] or any(is_inside(path, gone) for gone in excluded)
            ):
                continue  # disco dentro de uma pasta escolhida, que o usuário deixou de fora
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
        # Copiar o próprio repositório o faria crescer a cada cópia
        excluded = [] if is_remote(state["repo_path"]) else [os.path.realpath(state["repo_path"])]
        for path in state["exclude_paths"]:
            folder, name = os.path.split(path)
            real = os.path.join(os.path.realpath(folder), name)
            # A mesma pasta pode estar desmarcada no disco e marcada pelo link: o que foi marcado vale
            if not any(is_inside(root, real) for root in paths):
                excluded.append(real)
        return SourceSelection(
            paths=paths,
            skip_rebuildable=bool(state["skip_rebuildable"]),
            max_file_bytes=int(state["max_file_mb"] or 0) * 1024**2,
            excluded=[path for path in excluded if any(is_inside(path, root) for root in paths)],
            file_types=list(state["exclude_types"]),
            patterns=list(state["exclude_patterns"]),
            skip_hidden=bool(state["skip_hidden"]),
            cross_mounts=bool(state["cross_mounts"]),
        )

    def analyze_sources(self, *, cancel_event: threading.Event | None = None) -> UsageReport:
        """Mostra o que mais ocupa espaço entre os itens escolhidos, sem abrir o destino."""
        report = analyze_usage(self._selection(), cancel_event=cancel_event)
        if report is None:
            raise BackupCancelled("Cálculo cancelado.")
        return report

    def _keep_counts(self) -> dict[str, int]:
        state = self._load_state()
        return state["keep"] if state["retention"] == "custom" else RETENTION_POLICIES[state["retention"]]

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
                self._update_repo_state(repo.repo, initialized=True)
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
        self._update_repo_state(repo.repo, initialized=True)
        self.record_event(
            action="Repositório restic inicializado",
            reason=f"Destino {public_name(repo.repo)} preparado com cifra.",
            confirmation_state="confirmed",
            actor="user",
        )
        return {"ok": True, "repo_path": repo.repo}

    def estimate_backup(self, *, password: str, cancel_event: threading.Event | None = None) -> dict[str, Any]:
        """Calcula quanto a próxima cópia ocuparia, sem gravar nada."""
        repo, compression = self._open(password)
        return repo.estimate(
            self._selection(), limit=self._limit_bytes(), compression=compression, cancel_event=cancel_event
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
            and not (state["skip_on_battery"] and on_battery())
        )

    def _damaged_since_last_copy(
        self, repo: ResticRepository, sources: SourceSelection, *, cancel_event: threading.Event | None
    ) -> list[str]:
        """Documentos guardados na última cópia completa que viraram dados ilegíveis; vazio se forem poucos."""
        state = self._load_state()
        ours = repo.snapshots(only_ours=True)
        if not ours:
            return []
        complete = [s for s in ours if identity(s) == state["last_complete_id"]]
        # Sem uma cópia completa conhecida, cada uma pode ter documentos que as outras não têm
        previous = complete or ours[-_MAX_COMPARED_COPIES:]
        # O relógio pode ter estado adiantado em um dos registros: vale o mais antigo
        known = [parse_timestamp(str(s["time"])) for s in previous] + [parse_timestamp(state["last_backup_at"])]
        since = min((at.timestamp() for at in known if at is not None), default=0.0)
        accepted = parse_timestamp(state["changes_accepted_at"])
        if accepted is not None and accepted.timestamp() <= time.time():
            since = max(since, accepted.timestamp())
        scrambled: dict[str, int] = {}

        def _look(path: str, info: os.stat_result) -> None:
            # O ctime muda em qualquer gravação e, ao contrário do mtime, um programa não consegue fixá-lo
            if info.st_ctime >= since and became_scrambled(path):
                scrambled[path] = info.st_size

        # O arquivo embaralhado pode ter um nome que as regras do usuário deixam de fora da cópia
        everything = replace(sources, file_types=[], patterns=[], max_file_bytes=0)
        if analyze_usage(everything, cancel_event=cancel_event, on_file=_look, any_file_name=True) is None:
            raise BackupCancelled("Cópia cancelada.")
        if len(scrambled) < _MIN_DAMAGED_SHARE:
            return []
        stored: dict[str, int] = {}
        for snapshot in previous:
            stored |= {path: size for path, size in self._files_in(repo, str(snapshot["id"])) if is_document(path)}
        damaged = _match_damaged(scrambled, stored)
        enough = len(damaged) >= MIN_DAMAGED or (
            len(damaged) >= _MIN_DAMAGED_SHARE and len(damaged) * 2 >= len(stored)
        )
        return damaged if enough else []

    def _report_damage(self, problem: SuspiciousChanges) -> None:
        for item in self.pending_store.list_open():
            if item.kind == "backup_held":  # a lista mudou, e o usuário só pode reconhecer o que viu
                self.pending_store.resolve(item.pending_id, resolution="updated")
        self.pending_store.create(
            kind="backup_held",
            module_id="recovery",
            title="Cópia interrompida para proteger seus arquivos",
            summary=str(problem),
            evidence=f"{len(problem.paths)} documentos deixaram de ser legíveis desde a última cópia",
            affected_paths=problem.paths[:200],
            metadata={"total": len(problem.paths)},
        )

    def _make_room(
        self,
        repo: ResticRepository,
        estimate: SpaceEstimate,
        estimate_again: Callable[[], SpaceEstimate],
        *,
        cancel_event: threading.Event | None,
    ) -> None:
        """Apaga cópias antigas deste computador até a nova caber, se o usuário permitir.

        A mais recente, a última completa e as fixadas são sempre mantidas.
        """
        # Restos de uma cópia interrompida saem antes de qualquer versão antiga do usuário
        repo.discard_unfinished()
        estimate = replace(estimate, used_bytes=repo.used_bytes(), free_bytes=repo.free_bytes())
        if estimate.fits:
            return
        everything = [str(item["id"]) for item in repo.snapshots()]
        state = self._load_state()
        may_delete = self._can_delete() and state["when_full"] == "delete_oldest"
        ours = repo.snapshots(only_ours=True) if may_delete else []
        # A mais recente de verdade também fica, mesmo que outra tenha data no futuro
        latest = {identity(s) for s in ours[-1:] + [s for s in ours if not is_from_the_future(s)][-1:]}
        kept = latest | {state["last_complete_id"]}
        removable = [str(s["id"]) for s in ours if identity(s) not in kept and not is_pinned(s)]
        if removable:
            # Só apaga histórico se, sem ele, a cópia nova couber. O restic soma só o conteúdo; índices e
            # blocos do disco também ocupam, e com arquivos pequenos a diferença passa de 20%
            overhead = max(1.0, estimate.used_bytes / max(1, repo.bytes_needed_by())) * 1.03
            minimum = int(repo.bytes_needed_by(*(i for i in everything if i not in removable)) * overhead)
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
        accept_changes: int = 0,
    ) -> dict[str, Any]:
        """Copia as pastas escolhidas sem passar do limite de espaço do usuário.

        ``accept_changes`` é quantos documentos embaralhados o usuário viu e reconheceu como mudança dele.
        """
        actor = "suite" if initiated_by == "schedule" else "user"
        if not self._backup_lock.acquire(blocking=False):
            raise BackupError("Já há uma cópia em andamento.")
        try:
            repo, compression = self._open(password)
            selected_repo = repo.repo
            repo.verify(cancel_event=cancel_event, background=initiated_by == "schedule")  # antes de gravar ou apagar qualquer coisa
            if self._load_state()["writing"]:
                repo.discard_unfinished()  # o aplicativo foi fechado no meio da cópia anterior
            limit = self._limit_bytes()
            missing = self.missing_sources()
            sources = self._selection()
            # Antes de abrir espaço: é ali que as versões boas seriam apagadas para guardar as ruins
            damaged = self._damaged_since_last_copy(repo, sources, cancel_event=cancel_event)
            if len(damaged) > accept_changes:
                raise SuspiciousChanges(damaged)
            if accept_changes:
                self._update_state(changes_accepted_at=now_iso())

            def _estimate() -> SpaceEstimate:
                return repo.estimate(sources, limit=limit, compression=compression, cancel_event=cancel_event)

            estimate = _estimate()
            if estimate.files == 0:
                raise BackupError("Não há arquivos para copiar nas pastas escolhidas.")
            if not estimate.fits:
                self._make_room(repo, estimate, _estimate, cancel_event=cancel_event)
            self._update_repo_state(selected_repo, writing=True)
            summary = repo.backup(
                sources,
                allowance=space_allowance(repo.used_bytes(), repo.free_bytes(), limit),
                compression=compression,
                on_progress=on_progress,
                cancel_event=cancel_event,
                background=initiated_by == "schedule",
            )
            completed_at = now_iso()
            partial = bool(summary["partial"] or missing)
            # A cópia já existe: falhar ao apagar as antigas não pode fazê-la parecer perdida
            self._update_repo_state(selected_repo, last_backup_at=completed_at, initialized=True, writing=False)
            if not partial:
                mounts = {p: _mount_point(p) for p in self.source_paths()}
                if sources.cross_mounts:
                    mounts |= {p: p for p in mounts_inside(sources.paths, sources.excluded)}
                self._update_repo_state(
                    selected_repo, last_complete_id=str(summary["snapshot_id"]), source_mounts=mounts
                )
            cleanup_error = None
            if not repo.append_only:
                # Cópias incompletas em sequência não podem expulsar a última que tem tudo, e um relógio
                # que esteve adiantado não pode fazer a cópia nova parecer velha
                keep = {str(self._load_state()["last_complete_id"]), str(summary["snapshot_id"])}
                try:
                    repo.delete(*repo.expired(self._keep_counts(), keep=keep))
                except BackupError as exc:
                    cleanup_error = str(exc)
            stats = {
                "added_bytes": estimate.added_bytes,
                "used_bytes": repo.used_bytes(),
                "files": int(summary.get("total_files_processed") or 0),
                "source_bytes": int(summary.get("total_bytes_processed") or 0),
                "snapshots": len(repo.snapshots(only_ours=True)),
                "partial": partial,
                "missing": missing,
                "other_disks": [] if sources.cross_mounts else mounts_inside(sources.paths, sources.excluded),
                "links_only": linked_folders_left_out(sources.paths),
                "cleanup_error": cleanup_error,
            }
        except Exception as exc:
            if isinstance(exc, SuspiciousChanges):
                self._report_damage(exc)
            self.record_event(
                action="Falha na cópia pessoal", reason=str(exc), confirmation_state="failed", actor=actor
            )
            raise
        finally:
            self._backup_lock.release()

        self._update_repo_state(selected_repo, last_backup_stats=stats)
        for item in self.pending_store.list_open():
            if item.kind == "backup_held":
                self.pending_store.resolve(item.pending_id, resolution="resolved")
        if missing:
            reason = f"Pastas não encontradas: {', '.join(map(display_path, missing))}"
        elif partial:
            reason = "Alguns arquivos não puderam ser lidos e ficaram fora da cópia."
        elif stats["other_disks"]:
            reason = f"Outros discos ficaram de fora: {', '.join(map(display_path, stats['other_disks']))}"
        else:
            reason = f"Arquivos salvos em {public_name(display_path(repo.repo))}."
        self.record_event(
            action="Cópia pessoal concluída",
            reason=reason,
            confirmation_state="incomplete" if partial else "confirmed",
            actor=actor,
            evidence=f"Incluídos: {', '.join(map(display_path, sources.paths))}",
            details=stats,
        )
        return {"ok": True, "completed_at": completed_at, **stats}

    def _require_delete(self) -> None:
        if not self._can_delete():
            raise BackupError("Este destino só aceita acréscimos: as cópias não podem ser alteradas daqui.")

    def space_freed_by(self, snapshot_ids: list[str], *, password: str) -> int:
        """Quanto apagar estas cópias liberaria: só o que nenhuma outra usa."""
        repo = self._repository(password)
        repo.open()
        others = [str(s["id"]) for s in repo.snapshots() if s["id"] not in snapshot_ids]
        return max(0, repo.bytes_needed_by() - (repo.bytes_needed_by(*others) if others else 0))

    def copy_sizes(
        self,
        *,
        password: str,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[float], None] | None = None,
    ) -> dict[str, int]:
        """Espaço que cada cópia ocupa sozinha."""
        repo = self._repository(password)
        repo.open()
        ids = [str(s["id"]) for s in repo.snapshots()]
        total = repo.bytes_needed_by()
        sizes: dict[str, int] = {}
        for index, snapshot_id in enumerate(ids):
            if cancel_event is not None and cancel_event.is_set():
                raise BackupCancelled("Cálculo cancelado.")
            others = [other for other in ids if other != snapshot_id]
            sizes[snapshot_id] = max(0, total - (repo.bytes_needed_by(*others) if others else 0))
            if on_progress is not None:
                on_progress((index + 1) / len(ids))
        return sizes

    def delete_snapshots(self, snapshot_ids: list[str], *, password: str) -> int:
        """Apaga as cópias indicadas e devolve quantos bytes foram liberados."""
        ids = [_validate_snapshot_id(i) for i in snapshot_ids]
        if not ids or "latest" in ids:
            raise ValueError("Indique qual cópia apagar.")
        self._require_delete()
        repo = self._repository(password)
        repo.open()
        if any(is_pinned(s) and str(s["id"]).startswith(tuple(ids)) for s in repo.snapshots()):
            raise BackupError("Há uma cópia fixada entre as escolhidas. Solte-a antes de apagar.")
        before = repo.used_bytes()
        repo.delete(*ids)
        freed = self._after_cleanup(repo, before)
        self.record_event(
            action="Cópia apagada",
            reason=f"{format_bytes(freed)} liberados no destino.",
            confirmation_state="confirmed",
            actor="user",
            evidence=f"Instantâneo {', '.join(i[:8] for i in ids)}",
        )
        return freed

    def _after_cleanup(self, repo: ResticRepository, before: int) -> int:
        """Atualiza os números mostrados e devolve quanto espaço voltou."""
        used = repo.used_bytes()
        remaining = repo.snapshots(only_ours=True)
        stats = dict(self._load_state().get("last_backup_stats") or {})
        self._update_state(
            last_backup_stats={**stats, "used_bytes": used, "snapshots": len(remaining)},
            last_backup_at=str(remaining[-1]["time"]) if remaining else None,
        )
        return max(0, before - used)

    def expired_snapshots(self, *, password: str) -> list[str]:
        """Cópias que a regra atual de cópias antigas já dispensa."""
        self._require_delete()
        repo = self._repository(password)
        repo.open()
        ours = repo.snapshots(only_ours=True)
        latest = {identity(ours[-1])} if ours else set()
        return repo.expired(self._keep_counts(), keep={str(self._load_state()["last_complete_id"]), *latest})

    def optimize(self, *, password: str) -> int:
        """Reorganiza o destino para devolver espaço sem uso; nenhuma cópia é apagada."""
        self._require_delete()
        if not self._backup_lock.acquire(blocking=False):
            raise BackupError("Já há uma cópia em andamento.")
        try:
            repo = self._repository(password)
            repo.open()
            before = repo.used_bytes()
            repo.discard_unfinished()
            return self._after_cleanup(repo, before)
        finally:
            self._backup_lock.release()

    def label_snapshot(
        self, snapshot_id: str, *, password: str, name: str | None = None, pinned: bool | None = None
    ) -> str:
        """Dá nome a uma cópia ou a fixa, para que nenhuma limpeza a apague. Devolve o novo identificador."""
        clean_id = _validate_snapshot_id(snapshot_id)
        self._require_delete()
        repo = self._repository(password)
        repo.open()
        snapshot = next((s for s in repo.snapshots() if s["id"] == clean_id), None)
        if snapshot is None:
            raise BackupError("Esta cópia não existe mais no destino.")
        add: list[str] = []
        remove: list[str] = []
        if name is not None:
            clean = " ".join(name.split())
            if len(clean) > _MAX_NAME_LENGTH or not clean.isprintable():
                raise ValueError(f"Use um nome simples, com até {_MAX_NAME_LENGTH} caracteres.")
            current = snapshot_name(snapshot)
            if current != clean:
                remove += [name_tag(current)] if current else []
                add += [name_tag(clean)] if clean else []
        if pinned is not None and pinned != is_pinned(snapshot):
            (add if pinned else remove).append(PINNED_TAG)
        if not add and not remove:
            return clean_id
        return repo.retag(clean_id, add=add, remove=remove)

    def list_folder(self, snapshot_id: str, folder: str, *, password: str) -> list[dict[str, Any]]:
        """Itens guardados numa pasta de uma cópia."""
        return self._repository(password).list_folder(_validate_snapshot_id(snapshot_id), folder)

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
                name=snapshot_name(item),
                pinned=is_pinned(item),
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
        return self._files_in(self._repository(password), _validate_snapshot_id(snapshot_id))

    @staticmethod
    def _files_in(repo: ResticRepository, snapshot_id: str) -> list[tuple[str, int]]:
        res = repo.run("ls", "--json", snapshot_id, timeout=600.0)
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
        # A amostra só é possível se houver dados; pela rede, sairia cara
        sample_size = [] if repo.remote or not repo.snapshots() else ["--read-data-subset=2G"]
        check_res = repo.run("check", *sample_size, timeout=3600.0)
        if check_res.returncode != 0:
            result = f"Falha na verificação: {last_line(check_res.stderr)}"
            self._update_state(last_restore_test_at=now_iso(), last_restore_test_result=result)
            raise BackupError(result)

        latest = self.latest_snapshot(password=password)
        if sample_path:
            sample = [sample_path]
        else:
            small = [
                path
                for path, size in self._snapshot_files(latest.snapshot_id, password=password)
                if 0 < size <= _SAMPLE_FILE_BYTES and UNKNOWN_BYTE not in path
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
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Restaura arquivos em outra pasta ou sobrescreve originais após preservar fora de $HOME."""
        if not paths:
            raise ValueError("Selecione ao menos um arquivo para restaurar.")
        clean_snap_id = _validate_snapshot_id(snapshot_id)
        for item_path in paths:
            raw_p = str(item_path)
            if not raw_p or "\0" in raw_p or ".." in Path(raw_p).parts:
                raise ValueError(f"Caminho inválido para restauração: {item_path}")
        repo = self._repository(password)
        batches = _include_batches([str(path) for path in paths])

        if not overwrite_original:
            if destination_dir is None:
                raise ValueError("Informe a pasta de destino para restauração separada.")
            dest = Path(destination_dir)
            dest.mkdir(parents=True, exist_ok=True)
            # Um arquivo interrompido no meio já tem o tamanho final: só vai para o lugar o que terminou
            stage = Path(tempfile.mkdtemp(prefix="recuperacao-incompleta-", dir=dest))
            problems: list[str] = []
            try:
                for includes in batches:
                    res = repo.run("restore", clean_snap_id, "--target", str(stage), *includes, cancel_event=cancel_event)
                    if res.cancelled:
                        raise BackupCancelled("Recuperação cancelada. Nada foi alterado na pasta de destino.")
                    if is_disk_full(res.stderr):
                        # Guardar o que voltou deixaria o disco cheio
                        raise BackupError(f"Não há espaço em {display_path(dest)} para recuperar tudo. Nada foi gravado.")
                    if res.returncode != 0:
                        problems += error_lines(res.stderr)
                if problems and not any(path.is_file() for path in stage.rglob("*")):
                    raise BackupError(f"Falha ao restaurar arquivos: {problems[0]}")
                if problems:
                    # Um erro num item (como um link num pendrive exFAT) não pode custar os demais. Ficam à
                    # parte porque um arquivo com erro pode ter o tamanho certo e o conteúdo errado
                    kept = stage.rename(stage.with_name(stage.name.replace("incompleta", "com-erros")))
                    raise BackupError(f"A recuperação teve erros. O que voltou está em {kept}. Confira: {problems[0]}")
                missing = [str(path) for path in paths if not _came_back(stage, str(path))]
                try:
                    _move_into(stage, dest)
                except OSError as exc:
                    # Na pasta há, por exemplo, um arquivo com o nome de uma pasta recuperada
                    problem = f"{display_path(exc.filename2 or exc.filename or dest)}: {exc.strerror}"
                    kept = stage.rename(stage.with_name(stage.name.replace("incompleta", "com-erros")))
                    raise BackupError(
                        f"A recuperação teve erros. O que voltou está em {kept}. Confira: {problem}"
                    ) from exc
            finally:
                _remove_tree(stage)
            if missing:
                shown = ", ".join(map(display_path, missing[:3]))
                raise BackupError(f"Itens que não estão na cópia e não voltaram ({len(missing)} de {len(paths)}): {shown}")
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
            for includes in batches:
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
