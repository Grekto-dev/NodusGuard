"""Operações do restic com o espaço em disco sob controle.

Decisões que mantêm o consumo previsível:

- o tamanho exato do que será gravado é calculado antes (``--dry-run``), já comprimido;
- o crescimento é vigiado durante a cópia e ela para antes de passar do combinado;
- o que uma cópia interrompida gravou é devolvido com ``prune``;
- nada é guardado fora do destino: repositórios em disco não usam o cache local do restic.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from mintsec.backup_plan import SourceSelection
from mintsec.contracts import xdg_dir
from mintsec.formatting import parse_timestamp
from mintsec.runner import CommandResult

SNAPSHOT_TAG = "nodusguard"
UNKNOWN_BYTE = "\ufffd"  # o que o restic escreve no lugar de um byte fora de UTF-8
# Guardadas na própria cópia, para valerem também em outro computador ou após reinstalar
PINNED_TAG = "nodusguard-fixa"
_NAME_TAG = "nodusguard-nome:"

_MIN_REPACK_BYTES = 20 * 1024**2  # um pacote do restic
_INDEX_ROOM_BYTES = 8 * 1024**2  # índices gravados durante a limpeza
_MAX_PRUNE_STEPS = 200
_EXIT_PARTIAL = 3  # alguns arquivos de origem não puderam ser lidos; a cópia existe
_WATCH_SECONDS = 1.0
_ADDED_RE = re.compile(r"^Would add to the repository: .*?(?:\(([\d.]+)\s+(\w+)\s+stored\))?$", re.MULTILINE)
_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}
_MAX_CLOCK_ERROR = timedelta(days=1)
# Só com estas conclusões o restic afirma que há dano; outras falhas são da conferência, não do destino
_DAMAGE_RE = re.compile(r"^Fatal: (?:repository contains errors|LoadIndex returned errors)", re.MULTILINE)
# No fim da linha: o nome de um arquivo pode conter estas palavras
_DISK_FULL_RE = re.compile(r"^(?!.*xattr).*: no space left on device$", re.MULTILINE | re.IGNORECASE)
_NO_ACCESS_RE = re.compile(r": (?:permission denied|operation not permitted|read-only file system)$", re.MULTILINE)
_VERIFIED_SAMPLE = "256M"  # conteúdo sorteado que é relido a cada conferência
# Linhas do restic que não explicam a falha: novas tentativas, totais e o rastro interno do programa
_NOISE_RE = re.compile(
    r"retrying after|\.(?:s|go):\d+$|^(?:runtime|main|github\.com|golang\.org)[./]"
    r"|^Fatal: (?:There were \d+ errors|repository contains errors)"
)
_PARTIAL_FILE_RE = re.compile(r"^[0-9a-f]{64}-tmp-\d+$")


class BackupError(RuntimeError):
    """Falha de cópia com mensagem pronta para o usuário."""


class BackupCancelled(BackupError):
    pass


class DestinationUnavailable(BackupError):
    """O disco não está conectado ou a pasta ainda não foi preparada."""


class WrongPassword(BackupError):
    pass


class DestinationBusy(BackupError):
    """Outro computador ou programa está usando o destino agora."""

    def __init__(self) -> None:
        super().__init__("O destino das cópias está em uso por outro computador ou programa. Tente de novo em alguns minutos.")


class DestinationDamaged(BackupError):
    """Há arquivos estragados ou faltando no destino: uma cópia feita sobre eles não voltaria inteira."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            "O destino das cópias está danificado, e nada foi gravado nele. Escolha uma pasta nova, de preferência em "
            f"outro disco, e guarde a atual: o que não foi atingido ainda pode ser recuperado. Detalhe: {detail}"
        )


class SuspiciousChanges(BackupError):
    """Muitos documentos viraram dados ilegíveis desde a última cópia; nada foi gravado nem apagado."""

    def __init__(self, paths: list[str]) -> None:
        super().__init__(
            f"{len(paths)} documentos parecem embaralhados, como depois de um ransomware. "
            "Nada foi copiado, e as cópias antigas foram mantidas."
        )
        self.paths = paths


class SpaceLimitReached(BackupError):
    """A cópia não cabe no limite escolhido; nada ficou gravado."""

    def __init__(self, message: str, *, needed: int, allowed: int) -> None:
        super().__init__(message)
        self.needed = needed
        self.allowed = allowed


@dataclass
class SpaceEstimate:
    """Previsão do que a próxima cópia vai ocupar."""

    files: int
    source_bytes: int
    added_bytes: int
    used_bytes: int
    free_bytes: int | None
    limit_bytes: int | None
    same_disk: bool

    @property
    def fits(self) -> bool:
        allowed = space_allowance(self.used_bytes, self.free_bytes, self.limit_bytes)
        return allowed is None or self.added_bytes <= allowed

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "fits": self.fits}


def public_name(repo: str) -> str:
    """Endereço do destino sem a senha que alguns servidores recebem na URL."""
    # O usuário pode ser um e-mail e a senha pode ter "/" ou "@": vale tudo até o último "@"
    return re.sub(r"(//[^:/]*):.*@", r"\1:***@", repo)


def is_pinned(snapshot: dict[str, Any]) -> bool:
    return PINNED_TAG in (snapshot.get("tags") or [])


def is_from_the_future(snapshot: dict[str, Any]) -> bool:
    """Feita com o relógio adiantado."""
    at = parse_timestamp(snapshot["time"])
    return at is not None and at > datetime.now().astimezone() + _MAX_CLOCK_ERROR


def is_disk_full(errors: str) -> bool:
    return _DISK_FULL_RE.search(errors) is not None


def identity(snapshot: dict[str, Any]) -> str:
    """Identificador que não muda quando a cópia ganha nome ou é fixada."""
    return str(snapshot.get("original") or snapshot["id"])


def name_tag(name: str) -> str:
    return _NAME_TAG + name.replace("%", "%25").replace(",", "%2C")  # a vírgula separa etiquetas no restic


def snapshot_name(snapshot: dict[str, Any]) -> str:
    tag = next((t for t in snapshot.get("tags") or [] if t.startswith(_NAME_TAG)), _NAME_TAG)
    return urllib.parse.unquote(tag[len(_NAME_TAG) :])


def is_remote(repo: str) -> bool:
    return bool(re.match(r"^(rclone|sftp|rest|s3|b2|azure|gs|swift):", repo))


def folder_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except OSError:
                continue
    return total


def disk_reserve(total_bytes: int) -> int:
    """Espaço que nunca é usado, para o disco do usuário não encher por causa da cópia."""
    return min(5 * 1024**3, total_bytes // 10)


def space_allowance(used: int, free: int | None, limit: int | None) -> int | None:
    """Quanto a cópia ainda pode crescer; None quando não há como saber nem limite definido."""
    options = [value for value in (free, None if limit is None else limit - used) if value is not None]
    return max(0, min(options)) if options else None


class ResticRepository:
    """Um repositório restic e a senha para abri-lo."""

    def __init__(
        self,
        *,
        runner: Any,
        binary: str,
        repo: str,
        password: str,
        append_only: bool = False,
        reserve_bytes: int = 0,
        limit_bytes: int | None = None,
    ) -> None:
        self.runner = runner
        self.binary = binary
        self.repo = repo
        self.remote = is_remote(repo)
        self.append_only = append_only
        self.reserve_bytes = reserve_bytes  # 0 = automático
        self.limit_bytes = limit_bytes
        self.host = socket.gethostname()
        # Outras variáveis do restic no ambiente trocariam a senha ou o destino escolhidos na tela
        inherited = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("RESTIC_") or key.startswith("RESTIC_REST_")
        }
        self._env = {
            **inherited,
            "RESTIC_REPOSITORY": repo,  # fora da linha de comando, que outros usuários conseguem ler
            "RESTIC_PASSWORD": password,
            "RESTIC_PROGRESS_FPS": "1",
        }

    def run(self, command: str, *args: str, **kwargs: Any) -> CommandResult:
        if self.remote:
            cache = ["--cache-dir", str(xdg_dir("XDG_CACHE_HOME", ".cache") / "restic"), "--cleanup-cache"]
        else:
            cache = ["--no-cache"]
        return self.runner.run([self.binary, command, *cache, *args], env=self._env, **kwargs)

    def _checked(self, command: str, *args: str, failure: str, **kwargs: Any) -> CommandResult:
        res = self.run(command, *args, **kwargs)
        if res.returncode != 0:
            self._raise_known_cause(res)
            raise BackupError(f"{failure}: {last_line(res.stderr)}")
        return res

    @staticmethod
    def _raise_known_cause(res: CommandResult) -> None:
        if "wrong password" in res.stderr.lower():
            raise WrongPassword("Senha das cópias incorreta.")
        if is_disk_full(res.stderr):
            raise BackupError(
                "O disco do destino está cheio até para esta operação. Libere alguns MB nele e tente de novo."
            )
        if "already locked" in res.stderr:
            raise DestinationBusy

    def is_prepared(self) -> bool:
        """Indica se o destino em disco já contém um repositório."""
        return self.remote or (Path(self.repo) / "config").is_file()

    def open(self) -> int:
        """Confirma destino e senha; devolve a versão do formato do repositório."""
        if not self.is_prepared():
            raise DestinationUnavailable(
                f"O destino das cópias não está disponível: {public_name(self.repo)}. Conecte o disco e tente de novo."
            )
        res = self.run("cat", "--no-lock", "config", timeout=120.0)
        if res.returncode != 0:
            if "wrong password" in res.stderr.lower():
                raise WrongPassword("Senha das cópias incorreta.")
            raise DestinationUnavailable(f"Não foi possível abrir o destino das cópias: {last_line(res.stderr)}")
        # Só remove travas de processos que já terminaram, como os de um app fechado no meio
        self.run("unlock", timeout=120.0)
        try:
            return int(json.loads(res.stdout).get("version", 1))
        except (ValueError, AttributeError):
            return 1

    def verify(self, *, cancel_event: threading.Event | None = None, background: bool = False) -> None:
        """Confere se tudo o que as cópias usam está no destino e relê uma amostra do conteúdo.

        O restic reaproveita o que já foi guardado sem olhar se continua lá: sem isto, a cópia seguinte a um
        defeito no disco terminaria sem erros e não voltaria inteira. Pela rede, a leitura sairia cara.
        """
        if self.remote:
            return
        extra: dict[str, Any] = {"cancel_event": cancel_event or threading.Event(), "background": background}
        res = self.run("check", f"--read-data-subset={_VERIFIED_SAMPLE}", **extra)
        if "repository having size 0" in res.stderr:
            # Sem dados não há amostra: está vazio, como antes da primeira cópia, ou perdeu o índice
            res = self.run("check", **extra)
        if res.cancelled:
            raise BackupCancelled("Cópia cancelada.")
        if res.returncode == 0:
            return
        if not self.is_prepared():
            raise DestinationUnavailable("O destino das cópias foi desconectado durante a conferência. Nada foi gravado.")
        try:
            self._raise_known_cause(res)
        except DestinationBusy:
            return  # a cópia pode ser feita ao mesmo tempo; só a conferência exige exclusividade
        if _NO_ACCESS_RE.search(res.stderr):
            raise BackupError(f"Falta permissão para usar o destino das cópias: {last_line(res.stderr)}")
        if res.returncode == 1 and _DAMAGE_RE.search(res.stderr):
            raise DestinationDamaged(last_line(res.stderr))
        raise BackupError(f"A conferência do destino das cópias não terminou, e nada foi gravado: {last_line(res.stderr)}")

    def create(self) -> None:
        if not self.remote:
            folder = Path(self.repo)
            if not folder.parent.is_dir():
                raise DestinationUnavailable(f"A pasta {folder.parent} não existe. O disco está conectado?")
            if folder.is_dir() and any(folder.iterdir()):
                raise BackupError(f"A pasta {folder} já tem arquivos. Escolha uma pasta vazia para as cópias.")
        self._checked("init", failure="Falha ao preparar o destino das cópias", timeout=120.0)

    def used_bytes(self) -> int:
        if not self.remote:
            return folder_size(Path(self.repo))
        rclone = self.runner.which("rclone") if self.repo.startswith("rclone:") else None
        if rclone:
            # O restic só soma o que alguma cópia usa; restos de envios interrompidos também ocupam
            size = self.runner.run([rclone, "size", "--json", self.repo.removeprefix("rclone:")], timeout=600.0)
            if size.returncode == 0:
                return int(json.loads(size.stdout).get("bytes", 0))
        return self.bytes_needed_by()

    def bytes_needed_by(self, *snapshot_ids: str) -> int:
        """Espaço em uso se só estas cópias (ou todas, sem indicar nenhuma) fossem mantidas."""
        res = self._checked(
            "stats", "--mode", "raw-data", "--json", *snapshot_ids, failure="Falha ao medir as cópias", timeout=600.0
        )
        return int(json.loads(res.stdout).get("total_size", 0))

    def free_bytes(self) -> int | None:
        """Espaço utilizável no disco do destino, já descontada a reserva."""
        if self.remote:
            return None
        usage = shutil.disk_usage(self.repo)
        return max(0, usage.free - (self.reserve_bytes or disk_reserve(usage.total)))

    def shares_disk_with(self, paths: list[str]) -> bool:
        if self.remote:
            return False
        device = os.stat(self.repo).st_dev
        return any(os.path.exists(p) and os.stat(p).st_dev == device for p in paths)

    def estimate(
        self,
        sources: SourceSelection,
        *,
        limit: int | None,
        compression: str | None,
        cancel_event: threading.Event | None = None,
    ) -> SpaceEstimate:
        """Simula a cópia: lê e comprime tudo, sem gravar nada."""
        # O tamanho comprimido só sai no texto; os totais, só no JSON com o tamanho original.
        res = self.run(
            "backup",
            "--dry-run",
            "-v",
            *(["--compression", compression] if compression else []),
            *sources.arguments(),
            cancel_event=cancel_event,
        )
        if res.cancelled:
            raise BackupCancelled("Cálculo cancelado.")
        added = _ADDED_RE.search(res.stdout)
        processed = re.search(r"^processed (\d+) files, ([\d.]+)\s+(\w+)\s+in", res.stdout, re.MULTILINE)
        if res.returncode not in (0, _EXIT_PARTIAL) or added is None or added[1] is None or processed is None:
            raise BackupError(f"Falha ao calcular o espaço da cópia: {last_line(res.stderr)}")
        return SpaceEstimate(
            files=int(processed[1]),
            source_bytes=int(float(processed[2]) * _UNITS.get(processed[3], 1)),
            added_bytes=int(float(added[1]) * _UNITS.get(added[2], 1)),
            used_bytes=self.used_bytes(),
            free_bytes=self.free_bytes(),
            limit_bytes=limit,
            same_disk=self.shares_disk_with(sources.paths),
        )

    def backup(
        self,
        sources: SourceSelection,
        *,
        allowance: int | None,
        compression: str | None,
        on_progress: Callable[[float], None] | None = None,
        cancel_event: threading.Event | None = None,
        background: bool = False,
    ) -> dict[str, Any]:
        """Grava uma cópia sem deixar o destino crescer além de ``allowance`` bytes."""
        stop = threading.Event()
        finished = threading.Event()
        over_limit = threading.Event()
        lost = threading.Event()
        summary: dict[str, Any] = {}
        device = None if self.remote else os.stat(self.repo).st_dev

        def _is_still_there() -> bool:
            # Sem o disco, o restic recriaria a pasta no ponto de montagem e gravaria no lugar errado
            try:
                return device is None or (os.stat(self.repo).st_dev == device and self.is_prepared())
            except OSError:
                return False

        def _watch() -> None:
            start = folder_size(Path(self.repo)) if not self.remote else 0
            while not finished.wait(_WATCH_SECONDS):
                if cancel_event is not None and cancel_event.is_set():
                    stop.set()
                    return
                if not _is_still_there():
                    lost.set()
                    stop.set()
                    return
                if allowance is None or self.remote:
                    continue
                if folder_size(Path(self.repo)) - start > allowance:
                    over_limit.set()
                    stop.set()
                    return

        def _on_line(line: str) -> None:
            try:
                message = json.loads(line)
            except ValueError:
                return
            if message.get("message_type") == "summary":
                summary.update(message)
            elif message.get("message_type") == "status" and on_progress is not None:
                on_progress(float(message.get("percent_done") or 0.0))

        extra: dict[str, Any] = {"background": True} if background else {}
        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()
        try:
            res = self.run(
                "backup",
                "--json",
                "--tag",
                SNAPSHOT_TAG,
                "--host",
                self.host,
                *(["--compression", compression] if compression else []),
                *sources.arguments(),
                on_line=_on_line,
                cancel_event=stop,
                **extra,
            )
        finally:
            finished.set()
            watcher.join()
        if lost.is_set() or not _is_still_there():
            raise DestinationUnavailable("O destino das cópias foi desconectado durante a cópia. Nada foi concluído.")
        if res.cancelled:
            if summary.get("snapshot_id"):
                self.delete(str(summary["snapshot_id"]))  # terminou no instante em que era interrompida
            self.discard_unfinished()
            if over_limit.is_set():
                raise SpaceLimitReached(
                    "A cópia foi interrompida ao atingir o limite de espaço e o que ela gravou foi apagado.",
                    needed=0,
                    allowed=allowance or 0,
                )
            raise BackupCancelled("Cópia cancelada.")
        if res.returncode not in (0, _EXIT_PARTIAL) or not summary.get("snapshot_id"):
            try:
                self.discard_unfinished()
            except BackupError:
                pass  # o motivo original importa mais; a próxima cópia limpa os restos
            raise BackupError(f"Falha na cópia: {last_line(res.stderr)}")
        summary["unreadable"] = sum(1 for line in res.stderr.splitlines() if '"message_type":"error"' in line)
        summary["partial"] = res.returncode == _EXIT_PARTIAL
        return summary

    def discard_unfinished(self) -> None:
        """Apaga dados que nenhuma cópia concluída usa, como os de uma cópia interrompida."""
        if self.append_only:
            return
        self.run("unlock", timeout=120.0)
        self._prune()
        self._remove_partial_files()

    def _prune(self) -> None:
        """Devolve o espaço que nenhuma cópia usa.

        O restic regrava os pacotes parcialmente usados antes de apagar os antigos. Sem controle, isso
        chegaria a dobrar o espaço em uso e, com o disco quase cheio, impediria qualquer limpeza.
        """
        failure = "Falha ao liberar espaço das cópias"
        if self.remote:
            self._checked("prune", "--max-unused", "5%", failure=failure)  # reescrever tudo sairia caro
            return
        used = self.used_bytes()
        if self._room_to_repack(used) < used:
            self._checked("prune", "--max-unused", "unlimited", failure=failure)  # só apaga, não regrava
        for _step in range(_MAX_PRUNE_STEPS):
            used = self.used_bytes()
            room = self._room_to_repack(used)
            if room < _MIN_REPACK_BYTES:
                return
            self._checked("prune", "--max-unused", "0", "--max-repack-size", str(room), failure=failure)
            if room >= used or used - self.used_bytes() < 1024**2:
                return

    def _room_to_repack(self, used: int) -> int:
        room = shutil.disk_usage(self.repo).free - _INDEX_ROOM_BYTES
        if self.limit_bytes is not None:
            room = min(room, max(self.limit_bytes - used, _MIN_REPACK_BYTES))
        return room

    def _remove_partial_files(self) -> None:
        """Remove pacotes que o restic escrevia ao ser encerrado; o prune não os enxerga."""
        if self.remote:
            return
        locks = self.run("list", "locks", timeout=120.0)
        if locks.returncode != 0 or locks.stdout.strip():
            return
        for path in Path(self.repo, "data").glob("*/*-tmp-*"):
            if _PARTIAL_FILE_RE.match(path.name):
                path.unlink(missing_ok=True)

    def snapshots(self, *, only_ours: bool = False) -> list[dict[str, Any]]:
        """Cópias em ordem de data. ``only_ours``: feitas pelo NodusGuard neste computador."""
        ours = ["--tag", SNAPSHOT_TAG, "--host", self.host] if only_ours else []
        res = self._checked("snapshots", "--json", *ours, failure="Falha ao listar cópias", timeout=300.0)
        found = json.loads(res.stdout or "[]") or []
        if not found and 'Ignoring "' in res.stderr:
            raise DestinationDamaged(last_line(res.stderr))  # há cópias, mas nenhuma pôde ser lida
        return sorted(found, key=lambda item: parse_timestamp(item["time"]))

    def expired(self, keep_counts: dict[str, int], *, keep: set[str], ignored: int = 0) -> list[str]:
        """Cópias deste computador que a regra dispensa; as fixadas e ``keep`` (``identity``) nunca entram.

        Não olha para as de outros programas ou computadores. ``ignored``: quantas têm data no futuro e já
        foram compensadas em ``keep_counts``.
        """
        rules = [arg for period, count in keep_counts.items() if count > 0 for arg in (f"--keep-{period}", str(count))]
        if not rules:
            return []
        res = self._checked(
            "forget",
            "--dry-run",
            "--json",
            "--tag",
            SNAPSHOT_TAG,
            "--host",
            self.host,
            "--group-by",
            "host",
            *rules,
            failure="Falha ao apagar cópias antigas",
        )
        # Com --dry-run o restic pode acrescentar texto depois do JSON
        groups, _end = json.JSONDecoder().raw_decode(res.stdout.strip() or "[]")
        if not ignored:
            known = [item for group in groups for kind in ("keep", "remove") for item in group.get(kind) or []]
            future = sum(map(is_from_the_future, known))
            if future:
                # A regra guarda as mais novas pela data: as do futuro não podem ocupar a vaga das verdadeiras
                raised = {period: count + future for period, count in keep_counts.items() if count > 0}
                return self.expired(raised, keep=keep, ignored=future)
        removable = [item for group in groups for item in group.get("remove") or []]
        return [str(item["id"]) for item in removable if identity(item) not in keep and not is_pinned(item)]

    def delete(self, *snapshot_ids: str) -> None:
        if not snapshot_ids:
            return  # sem indicar cópias, o forget agiria sobre todas
        self._checked("forget", *snapshot_ids, failure="Falha ao apagar a cópia")
        self._prune()

    def retag(self, snapshot_id: str, *, add: list[str], remove: list[str]) -> str:
        """Troca etiquetas de uma cópia. O restic a regrava, e o novo identificador é devolvido."""
        changes = [arg for tag in remove for arg in ("--remove", tag)] + [arg for tag in add for arg in ("--add", tag)]
        origin = next(identity(s) for s in self.snapshots() if s["id"] == snapshot_id)
        self._checked("tag", *changes, snapshot_id, failure="Falha ao alterar a cópia")
        return next(str(s["id"]) for s in reversed(self.snapshots()) if identity(s) == origin)

    def list_folder(self, snapshot_id: str, folder: str) -> list[dict[str, Any]]:
        """Itens guardados diretamente em uma pasta da cópia, pastas primeiro."""
        # Um nome fora de UTF-8 volta do restic com "\ufffd" e não serve para pedir a pasta: lista tudo e filtra
        wanted = [] if UNKNOWN_BYTE in folder else [folder]
        res = self._checked("ls", "--no-lock", "--json", snapshot_id, *wanted, failure="Falha ao ler a cópia", timeout=600.0)
        items = []
        for line in res.stdout.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            path = item.get("path")
            if path and path != folder and os.path.dirname(path) == (folder.rstrip("/") or "/"):
                items.append({key: item.get(key) for key in ("name", "path", "type", "size", "mtime")})
        return sorted(items, key=lambda item: (item["type"] != "dir", str(item["name"]).casefold()))


def error_lines(text: str) -> list[str]:
    """As linhas que explicam a falha ou, se nenhuma explicar, todas."""
    lines = [public_name(line.strip()) for line in text.splitlines() if line.strip()]
    return [line for line in lines if not _NOISE_RE.search(line)] or lines or ["sem detalhes"]


def last_line(text: str) -> str:
    return error_lines(text)[-1]
