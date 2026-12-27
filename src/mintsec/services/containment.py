"""Resposta a documentos embaralhados em sequência: avisar e, se o usuário quiser, pausar o programa."""

from __future__ import annotations

import math
import os
import signal
import time
from collections.abc import Callable
from typing import Any

from mintsec.config import ConfigStore
from mintsec.contracts import PendingDecision
from mintsec.document_watch import DamageReport, ProcessRef, parent_pid, process_ref, process_state
from mintsec.formatting import display_path
from mintsec.history import HistoryStore
from mintsec.pending import PendingStore

MAX_LISTED_PATHS = 200
_QUIET_SECONDS = 600.0
_TAIL_SECONDS = 5.0
_EPISODE_SECONDS = 120.0  # sem dano por esse tempo, o próximo é um caso novo
_SYSTEM_FOLDERS = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/")
# Parar um destes congelaria a tela, e o usuário não conseguiria responder ao aviso
_SESSION_PROGRAMS = (
    "systemd", "dbus-", "Xorg", "Xwayland", "cinnamon", "csd-", "gnome-", "gsd-", "mate-", "marco", "xfce", "xfwm",
    "xfdesktop", "plasma", "kwin", "muffin", "nemo", "lightdm", "pipewire", "wireplumber", "pulseaudio", "ibus",
)  # fmt: skip
_INTERPRETERS = ("python", "bash", "sh", "dash", "perl", "ruby", "node", "java")


def _describe(total: int) -> str:
    return f"{total} documentos deixaram de ser legíveis"


class ContainmentError(RuntimeError):
    """O programa não pôde ser pausado, retomado ou encerrado."""


def _program_name(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            words = [os.fsdecode(word) for word in handle.read(4096).split(b"\0") if word]
        with open(f"/proc/{pid}/comm", "rb") as handle:
            name = os.fsdecode(handle.read().rstrip(b"\n"))
    except OSError:
        return ""
    interpreter = os.path.basename(words[0]) if words else ""
    if interpreter.startswith(_INTERPRETERS) and not {"-c", "-e", "-m"}.intersection(words[1:]):
        # De um script interessa o nome dele, não o do interpretador
        script = next((word for word in words[1:] if not word.startswith("-")), None)
        if script is not None:
            return display_path(f"{os.path.basename(script)[:60]} ({interpreter})")
    return display_path(name)


def _may_be_paused(pid: int) -> bool:
    current = os.getpid()
    while current > 1:  # nem o próprio aplicativo, nem quem o iniciou
        if current == pid:
            return False
        current = parent_pid(current)
    try:
        program = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return False
    # O nome sozinho não basta: um programa malicioso pode se chamar "cinnamon"
    return not (program.startswith(_SYSTEM_FOLDERS) and os.path.basename(program).startswith(_SESSION_PROGRAMS))


def _send(ref: ProcessRef, number: signal.Signals) -> bool:
    """Envia o sinal ao processo certo, mesmo que o número dele já tenha sido reaproveitado."""
    try:
        handle = os.pidfd_open(ref.pid)
    except OSError:
        return False
    try:
        if not ref.is_running():
            return False
        signal.pidfd_send_signal(handle, number)
        return True
    except OSError:
        return False
    finally:
        os.close(handle)


def _is_stopped(ref: ProcessRef) -> bool:
    return process_state(ref.pid) in ("T", "t")


def _wait_until(condition: Callable[[], bool], seconds: float = 2.0) -> bool:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


def _processes(decision: PendingDecision) -> list[ProcessRef]:
    return [ProcessRef(int(pid), int(started)) for pid, started in decision.metadata.get("processes") or []]


def _with_descendants(processes: list[ProcessRef]) -> list[ProcessRef]:
    """Os programas e tudo o que eles iniciaram: parar só o principal deixaria os demais trabalhando."""
    children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            children.setdefault(parent_pid(int(name)), []).append(int(name))
    found = {ref.pid: ref for ref in processes}
    queue = [ref.pid for ref in processes if ref.is_running()]
    while queue:
        for pid in children.get(queue.pop(), []):
            ref = process_ref(pid)
            if pid not in found and ref is not None:
                found[pid] = ref
                queue.append(pid)
    return list(found.values())


def _pause_all(processes: list[ProcessRef]) -> list[ProcessRef]:
    processes = [ref for ref in processes if _may_be_paused(ref.pid)]
    # O principal primeiro, para não iniciar outros enquanto os seus são parados
    for ref in processes:
        _send(ref, signal.SIGSTOP)
    processes = _with_descendants(processes)
    sent = [ref for ref in processes if _may_be_paused(ref.pid) and _send(ref, signal.SIGSTOP)]
    return [ref for ref in sent if _wait_until(lambda ref=ref: _is_stopped(ref))]


class ContainmentService:
    """Pausa só programas do próprio usuário, e sozinha apenas se ele tiver escolhido isso."""

    def __init__(self, *, config_store: ConfigStore, pending_store: PendingStore, history_store: HistoryStore) -> None:
        self.config_store = config_store
        self.pending_store = pending_store
        self.history_store = history_store
        self._allowed: set[ProcessRef] = set()  # programas que o usuário mandou continuar
        self._reported_at: dict[str, float] = {}  # pendência -> último dano somado a ela
        self._last_pause = ("", 0.0)  # pendência e instante
        self._quiet_folders: dict[str, float] = {}  # pasta com mudanças reconhecidas -> até quando não avisar

    def _record(self, action: str, reason: str, *, actor: str, app_name: str, evidence: str) -> None:
        self.history_store.record(
            module_id="recovery",
            action=action,
            reason=reason,
            confirmation_state="confirmed",
            actor=actor,
            app_name=app_name,
            evidence=evidence,
        )

    def _create_paused(self, paused: list[ProcessRef], **details: Any) -> PendingDecision:
        """Registra a pausa; se nem isso for possível, solta o programa, que ficaria parado sem explicação."""
        metadata = {"processes": [[ref.pid, ref.started] for ref in paused], "total": details.pop("total")}
        try:
            return self.pending_store.create(
                kind="paused_app",
                module_id="recovery",
                title="Um aplicativo está pausado",
                metadata=metadata,
                group_repeated=False,  # cada pausa guarda os processos dela
                **details,
            )
        except Exception:
            for ref in paused:
                _send(ref, signal.SIGCONT)
            raise

    def _is_recognized(self, report: DamageReport) -> bool:
        if report.processes:
            return self._allowed.issuperset(report.processes)  # outro programa na mesma pasta é outro caso
        now = time.monotonic()
        return all(self._quiet_folders.get(os.path.dirname(path), 0.0) > now for path in report.paths)

    def _join_open(self, kind: str, report: DamageReport, processes: list[ProcessRef]) -> PendingDecision | None:
        """Soma o que aconteceu a um aviso ainda aberto, em vez de abrir outro."""
        involved = {ref.pid for ref in processes}
        for item in self.pending_store.list_open():
            known = {ref.pid for ref in _processes(item)}
            # O que chega sem autor logo depois de uma pausa foi feito antes dela
            is_tail = item.pending_id == self._last_pause[0] and time.monotonic() - self._last_pause[1] < _TAIL_SECONDS
            if not (is_tail and not involved) and (
                item.kind != kind
                or (kind == "paused_app" and not known & (involved | set(map(parent_pid, involved))))
            ):
                continue

            now = time.monotonic()
            is_new_episode = now - self._reported_at.get(item.pending_id, -math.inf) > _EPISODE_SECONDS
            self._reported_at[item.pending_id] = now

            def _extend(current: PendingDecision) -> None:
                if is_new_episode:
                    current.metadata.pop("notified", None)  # o aviso ficou aberto e aconteceu de novo
                others = [path for path in report.paths if path not in current.affected_paths]
                total = int(current.metadata.get("total") or 0) + len(others)
                current.metadata["total"] = total
                current.evidence = _describe(total)
                current.affected_paths += others[: MAX_LISTED_PATHS - len(current.affected_paths)]
                old = current.metadata.get("processes") or []
                new = [[ref.pid, ref.started] for ref in processes]
                current.metadata["processes"] = old + [ref for ref in new if ref not in old]

            return self.pending_store.update(item.pending_id, _extend)
        return None

    def handle_damage(self, report: DamageReport) -> PendingDecision | None:
        """Pausa o programa, se o usuário escolheu isso, e registra o que precisa ser revisto."""
        if self._is_recognized(report):
            return None
        names = ", ".join(dict.fromkeys(filter(None, (_program_name(ref.pid) for ref in report.processes))))
        wants_pause = self.config_store.load().pause_policy == "auto_pause" and report.is_certain
        paused = _pause_all(report.processes) if wants_pause else []
        joined = self._join_open(
            "paused_app" if paused else "damaged_documents", report, paused or report.processes
        )
        if joined is not None:
            return joined
        summary = "Vários documentos viraram dados ilegíveis em sequência, como faz um ransomware."
        details: dict[str, Any] = {
            "app_name": names or "Programa não identificado",
            "summary": summary,
            "evidence": _describe(len(report.paths)),
            "affected_paths": report.paths[:MAX_LISTED_PATHS],
        }
        if paused:
            created = self._create_paused(paused, total=len(report.paths), **details)
            self._last_pause = (created.pending_id, time.monotonic())
        else:
            created = self.pending_store.create(
                kind="damaged_documents",
                module_id="recovery",
                title="Seus documentos estão sendo embaralhados",
                metadata={
                    "processes": [[ref.pid, ref.started] for ref in report.processes],
                    "total": len(report.paths),
                },
                **details,
            )
        self._reported_at[created.pending_id] = time.monotonic()
        self._record(
            "Aplicativo pausado" if paused else "Documentos embaralhados",
            summary,
            actor="suite",
            app_name=names,
            evidence=details["evidence"],
        )
        return created

    def allow(self, decision: PendingDecision) -> None:
        """O usuário reconheceu as mudanças: este programa não gera novos avisos até ser fechado.

        Sem programa identificado, o que se repete nas mesmas pastas fica sem aviso por alguns minutos.
        """
        self._allowed.update(_processes(decision))
        if decision.metadata.get("processes"):
            return
        until = time.monotonic() + _QUIET_SECONDS
        self._quiet_folders.update({os.path.dirname(path): until for path in decision.affected_paths})

    def can_pause(self, decision: PendingDecision) -> bool:
        return any(ref.is_running() and _may_be_paused(ref.pid) for ref in _processes(decision))

    def pause(self, decision: PendingDecision) -> PendingDecision:
        """Pausa, a pedido do usuário, o programa de um aviso."""
        paused = _pause_all(_processes(decision))
        if not paused:
            raise ContainmentError("O programa já foi fechado ou não pôde ser pausado.")
        self._record(
            "Aplicativo pausado",
            "Pausado a pedido do usuário.",
            actor="user",
            app_name=decision.app_name,
            evidence=decision.evidence,
        )
        created = self._create_paused(
            paused,
            app_name=decision.app_name,
            summary=decision.summary,
            evidence=decision.evidence,
            affected_paths=decision.affected_paths,
            total=decision.metadata.get("total") or len(decision.affected_paths),
        )
        self.pending_store.resolve(decision.pending_id, resolution="paused")
        return created

    def resume(self, decision: PendingDecision) -> None:
        self.allow(decision)
        if not any(ref.is_running() for ref in _processes(decision)):
            raise ContainmentError("O programa já tinha sido fechado. Confira seus documentos.")
        for ref in _processes(decision):
            if _send(ref, signal.SIGCONT) and not _wait_until(lambda ref=ref: not _is_stopped(ref)):
                raise ContainmentError("O programa não voltou a funcionar.")

    def terminate(self, decision: PendingDecision) -> None:
        # Um programa parado só receberia o SIGTERM depois de voltar a rodar, e poderia ignorá-lo
        for ref in _processes(decision):
            if _send(ref, signal.SIGKILL) and not _wait_until(lambda ref=ref: not ref.is_running()):
                raise ContainmentError("O programa não pôde ser encerrado.")

    def settle_closed(self) -> bool:
        """Troca avisos de pausa cujo programa não existe mais, como depois de reiniciar o PC."""
        closed = [
            item
            for item in self.pending_store.list_open()
            if item.kind == "paused_app"
            and "processes" in item.metadata
            and not any(ref.is_running() for ref in _processes(item))
        ]
        for item in closed:
            self.pending_store.create(
                kind="damaged_documents",
                module_id="recovery",
                app_name=item.app_name,
                title="Confira seus documentos",
                summary="O programa que estava pausado foi fechado, mas os documentos continuam alterados.",
                evidence=item.evidence,
                affected_paths=item.affected_paths,
                metadata={"notified": True},
            )
            self.pending_store.resolve(item.pending_id, resolution="gone")
        return bool(closed)
