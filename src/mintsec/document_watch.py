"""Vigia as pastas pessoais e avisa quando vários documentos viram dados embaralhados.

Usa o inotify em uma linha de execução própria, sem privilégios. O inotify não diz quem gravou:
enquanto há suspeita, os programas do usuário com arquivos abertos para escrita são conferidos em
``/proc``, e o arquivo é reconhecido pelo inode, que continua o mesmo se ele for renomeado.
"""

from __future__ import annotations

import ctypes
import errno
import logging
import math
import os
import select
import stat
import struct
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from mintsec.scrambled import became_scrambled, is_document

MIN_DAMAGED = 5  # um ou dois arquivos podem ser coincidência
_WINDOW_SECONDS = 120.0
_MAX_FOLDERS = 20_000
_MIN_SAMPLE_INTERVAL = 0.005
_MAX_SAMPLE_SHARE = 0.4  # parte de um núcleo que a procura pelo programa pode usar
_HOT_SECONDS = 3.0  # quanto tempo procurar o programa depois de cada arquivo suspeito
_AUTHOR_WAIT_SECONDS = 1.5  # quanto esperar pelo programa depois de já haver dano suficiente
# Leem documentos e gravam dados cifrados em outra pasta: sobre eles há só o aviso. O nome é fácil de
# imitar, mas quem o fizer perde apenas a pausa automática
_BACKUP_PROGRAMS = {"restic", "borg", "borgmatic", "duplicity", "duplicacy", "deja-dup", "kopia", "rclone", "vorta"}
_SKIPPED_FOLDERS = {"node_modules", "__pycache__", "venv", "target"}

_CLOSE_WRITE, _MOVED_FROM, _MOVED_TO, _CREATE, _DELETE = 0x8, 0x40, 0x80, 0x100, 0x200
_OVERFLOW, _IGNORED, _ISDIR = 0x4000, 0x8000, 0x40000000
_ONLYDIR, _DONT_FOLLOW, _EXCL_UNLINK = 0x01000000, 0x02000000, 0x04000000
_MASK = _CLOSE_WRITE | _MOVED_FROM | _MOVED_TO | _CREATE | _DELETE | _ONLYDIR | _DONT_FOLLOW | _EXCL_UNLINK
_EVENT = struct.Struct("iIII")

_libc = ctypes.CDLL(None, use_errno=True)

Inode = tuple[int, int]


@dataclass(frozen=True)
class ProcessRef:
    """Um processo; o instante de início o distingue de outro que receba o mesmo número."""

    pid: int
    started: int

    def is_running(self) -> bool:
        return _start_time(self.pid) == self.started


@dataclass
class DamageReport:
    paths: list[str]
    processes: list[ProcessRef] = field(default_factory=list)
    is_certain: bool = False  # os programas foram vistos gravando os arquivos perdidos


def _stat_fields(pid: int) -> list[str]:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return text[text.rindex(")") + 2 :].split()  # o nome pode conter espaços e parênteses


def _start_time(pid: int) -> int | None:
    fields = _stat_fields(pid)
    return int(fields[19]) if fields and fields[0] not in "ZX" else None


def process_state(pid: int) -> str:
    fields = _stat_fields(pid)
    return fields[0] if fields else ""


def process_ref(pid: int) -> ProcessRef | None:
    started = _start_time(pid)
    return None if started is None else ProcessRef(pid, started)


def parent_pid(pid: int) -> int:
    fields = _stat_fields(pid)
    return int(fields[1]) if fields else 0


def _is_backup_program(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="replace").strip() in _BACKUP_PROGRAMS
    except OSError:
        return False


def _has_content(path: str) -> bool:
    try:
        return os.lstat(path).st_size > 0
    except OSError:
        return False


class _WriterSampler:
    """Anota quais programas do usuário têm quais arquivos abertos para escrita."""

    def __init__(self) -> None:
        self._written: dict[int, int] = {}
        self.writers: dict[Inode, set[ProcessRef]] = {}
        self._worked: dict[Inode, set[ProcessRef]] = {}  # vistos avançando no arquivo ou abrindo-o
        self._readers: dict[str, set[ProcessRef]] = {}  # documento -> quem o tinha aberto para leitura
        self._seen: set[ProcessRef] = set()
        self._active: set[int] = set()  # gravaram algo enquanto eram observados
        self.parents: dict[ProcessRef, ProcessRef] = {}

    def sample(self) -> None:
        uid, own = os.getuid(), os.getpid()
        for name in os.listdir("/proc"):
            if not name.isdigit() or int(name) == own:
                continue
            pid = int(name)
            try:
                if os.stat(f"/proc/{pid}").st_uid != uid:
                    continue
                with open(f"/proc/{pid}/io", "rb") as handle:
                    written = int(handle.read().split(b"wchar: ")[1].split(b"\n")[0])
                previous = self._written.get(pid)
                if previous == written:
                    continue  # não gravou nada desde a última olhada
                if previous is not None:
                    self._active.add(pid)
                self._written[pid] = written
                self._note_open_files(pid)
            except (OSError, IndexError, ValueError):
                continue

    def _note_open_files(self, pid: int) -> None:
        ref: ProcessRef | None = None
        for number in os.listdir(f"/proc/{pid}/fd"):
            try:
                info = os.stat(f"/proc/{pid}/fd/{number}")
                if not stat.S_ISREG(info.st_mode):
                    continue
                with open(f"/proc/{pid}/fdinfo/{number}", "rb") as handle:
                    position, flags = handle.read(200).split(b"flags:")
                flags = int(flags.split()[0], 8)
            except (OSError, IndexError, ValueError):
                continue
            document = ""
            if flags & os.O_ACCMODE == os.O_RDONLY:
                try:
                    document = os.readlink(f"/proc/{pid}/fd/{number}").removesuffix(" (deleted)")
                except OSError:
                    continue
                if not is_document(document):
                    continue
            ref = ref or process_ref(pid)
            if ref is None:
                return
            if ref not in self.parents:
                parent = process_ref(parent_pid(pid))
                if parent is not None:
                    self.parents[ref] = parent
            if document:
                self._readers.setdefault(document, set()).add(ref)
                continue
            inode = (info.st_dev, info.st_ino)
            known = self.writers.setdefault(inode, set())
            is_new = ref in self._seen and ref not in known
            if is_new or int(position.split()[1]) > 0:
                self._worked.setdefault(inode, set()).add(ref)
            known.add(ref)
        if ref is not None:
            self._seen.add(ref)

    def authors(self, inodes: Iterable[Inode]) -> tuple[list[ProcessRef], bool]:
        """Programas que gravaram pelo menos dois dos arquivos, e se há certeza disso.

        Só há certeza sobre quem foi visto trabalhando neles, e não apenas os mantendo abertos. Se cada
        arquivo foi gravado por um processo diferente, o suspeito é o programa que os iniciou.
        """
        inodes = list(inodes)
        worked = Counter(ref for inode in inodes for ref in self._worked.get(inode, ()))
        certain = [ref for ref, count in worked.items() if count >= 2 and ref.pid in self._active]
        if certain:
            return certain, True
        direct = Counter(ref for inode in inodes for ref in self.writers.get(inode, ()))
        found = [ref for ref, count in direct.items() if count >= 2]
        if found:
            return found, False
        parents = Counter(self.parents[ref] for ref in direct if ref in self.parents)
        return [ref for ref, count in parents.items() if count >= 3], True

    def replacers_of(self, lost: set[str], among: Iterable[ProcessRef]) -> list[ProcessRef]:
        """Quais destes programas leram, eles ou os processos que iniciaram, sobretudo os documentos perdidos.

        Uma cópia de segurança cifrada também lê documentos e grava em outra pasta, mas quase tudo o que ela
        lê continua no lugar.
        """
        gone: Counter[ProcessRef] = Counter()
        kept: Counter[ProcessRef] = Counter()
        for path, readers in self._readers.items():
            programs = readers | {self.parents[ref] for ref in readers if ref in self.parents}
            (gone if path in lost else kept).update(programs)
        return [ref for ref in among if gone[ref] >= max(2, kept[ref]) and not _is_backup_program(ref.pid)]

    def clear(self) -> None:
        self._readers.clear()
        self._written.clear()
        self._active.clear()
        self.writers.clear()
        self._worked.clear()
        self._seen.clear()
        self.parents.clear()


class DocumentWatcher:
    """Chama ``on_damage`` (fora da interface) quando vários documentos são embaralhados em sequência."""

    def __init__(self, on_damage: Callable[[DamageReport], None]) -> None:
        self._on_damage = on_damage
        self._watch: _Watch | None = None

    @property
    def active(self) -> bool:
        return self._watch is not None and self._watch.is_alive()

    @property
    def ready(self) -> threading.Event:
        """Sinalizado quando todas as pastas já estão sendo acompanhadas."""
        return self._watch.ready if self._watch is not None else threading.Event()

    @property
    def is_complete(self) -> bool:
        """Falso se a vigia não começou ou se há mais pastas do que o sistema permite acompanhar."""
        return self._watch is None or self._watch.is_complete

    def start(self, folders: Iterable[str], *, ignored: str = "") -> None:
        """``ignored``: o destino das cópias, onde é normal surgirem arquivos cifrados."""
        if not self.active:
            roots = [os.path.realpath(folder) for folder in folders]
            self._watch = _Watch(roots, self._on_damage, ignored=os.path.realpath(ignored) if ignored else "")
            self._watch.start()

    def stop(self) -> None:
        """Pede o fim sem esperar: a vigia pode estar presa num disco lento."""
        if self._watch is not None:
            self._watch.finish()
            self._watch = None


class _Watch(threading.Thread):
    """Uma execução da vigia, com estado só dela."""

    def __init__(self, folders: list[str], on_damage: Callable[[DamageReport], None], *, ignored: str) -> None:
        super().__init__(name="nodusguard-documents", daemon=True)
        self.ready = threading.Event()
        self.is_complete = True
        self._roots = folders
        self._ignored = ignored
        self._on_damage = on_damage
        self._stopping = threading.Event()
        self._wake_read, self._wake_write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._wake_lock = threading.Lock()
        self._handle = -1
        self._folders: dict[int, str] = {}
        self._scrambled: dict[str, tuple[float, Inode]] = {}
        self._removed: dict[str, float] = {}
        self._created: dict[str, float] = {}
        self._moving: dict[int, str] = {}  # número da mudança de nome -> nome antigo
        self._old_names: dict[str, str] = {}
        self._sampler = _WriterSampler()
        self._enough_since: float | None = None
        self._last_count = 0
        self._hot_until = 0.0
        self._held: DamageReport | None = None  # já há autor e dano, mas talvez dê para ter certeza

    def finish(self) -> None:
        self._stopping.set()
        with self._wake_lock:
            if self._wake_write >= 0:
                os.write(self._wake_write, b"x")

    def run(self) -> None:
        self._handle = _libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if self._handle < 0:
                self.is_complete = False  # acabou a cota de vigias do sistema
                return
            for folder in self._roots:
                self._watch_tree(folder)
            self.ready.set()
            self._follow()
        finally:
            self.ready.set()
            if self._handle >= 0:
                os.close(self._handle)
            with self._wake_lock:
                os.close(self._wake_read)
                os.close(self._wake_write)
                self._wake_write = -1

    def _follow(self) -> None:
        interval = _MIN_SAMPLE_INTERVAL
        poller = select.poll()
        poller.register(self._handle, select.POLLIN)
        poller.register(self._wake_read, select.POLLIN)
        while not self._stopping.is_set():
            hot = time.monotonic() < self._hot_until
            if hot:
                wait = math.ceil(interval * 1000)
            else:
                wait = 100 if self._enough_since is not None else None  # há um aviso por dar
            events = poller.poll(wait)
            if hot:
                before = time.thread_time()
                self._sampler.sample()
                cost = time.thread_time() - before
                interval = max(_MIN_SAMPLE_INTERVAL, cost * (1 / _MAX_SAMPLE_SHARE - 1))
            if events:
                self._read_events()
            if self._scrambled or self._held is not None:
                self._evaluate()

    def _watch_tree(self, top: str) -> None:
        """Acompanha a pasta e as subpastas do mesmo disco, das mais rasas para as mais fundas."""
        try:
            device = os.lstat(top).st_dev
        except OSError:
            return
        queue = deque([top])
        while queue and not self._stopping.is_set():
            if len(self._folders) >= _MAX_FOLDERS:
                self.is_complete = False
                return
            folder = queue.popleft()
            if folder == self._ignored:
                continue
            watch = _libc.inotify_add_watch(self._handle, os.fsencode(folder), _MASK)
            if watch < 0:
                if ctypes.get_errno() == errno.ENOSPC:  # acabou a cota de pastas do sistema
                    self.is_complete = False
                    return
                continue
            self._folders[watch] = folder
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if (
                            entry.is_dir(follow_symlinks=False)
                            and not entry.name.startswith(".")
                            and entry.name not in _SKIPPED_FOLDERS
                            and entry.stat(follow_symlinks=False).st_dev == device
                        ):
                            queue.append(entry.path)
            except OSError:
                continue

    def _read_events(self) -> None:
        try:
            data = os.read(self._handle, 256 * 1024)
        except OSError:
            return
        offset = 0
        while offset < len(data):
            watch, mask, cookie, size = _EVENT.unpack_from(data, offset)
            name = os.fsdecode(data[offset + _EVENT.size : offset + _EVENT.size + size].rstrip(b"\0"))
            offset += _EVENT.size + size
            if mask & _OVERFLOW:
                for root in self._roots:  # pastas criadas nesse intervalo passariam despercebidas
                    self._watch_tree(root)
            elif mask & _IGNORED:
                self._folders.pop(watch, None)
            elif name and watch in self._folders:
                path = os.path.join(self._folders[watch], name)
                if mask & _ISDIR:
                    self._on_folder_event(path, mask)
                else:
                    self._on_file_event(path, mask, cookie)

    def _on_folder_event(self, path: str, mask: int) -> None:
        name = os.path.basename(path)
        if mask & _MOVED_FROM:
            for watch, folder in list(self._folders.items()):
                if folder == path or folder.startswith(f"{path}/"):
                    _libc.inotify_rm_watch(self._handle, watch)
                    self._folders.pop(watch, None)
        elif mask & (_CREATE | _MOVED_TO) and not name.startswith(".") and name not in _SKIPPED_FOLDERS:
            self._watch_tree(path)

    def _on_file_event(self, path: str, mask: int, cookie: int) -> None:
        now = time.monotonic()
        if mask & (_DELETE | _MOVED_FROM):
            self._scrambled.pop(path, None)
            if is_document(path):
                self._removed[path] = now
                if mask & _MOVED_FROM:
                    self._moving[cookie] = path
            return
        if mask & _CREATE:
            self._created[path] = now
            try:
                if os.lstat(path).st_nlink < 2:
                    return  # ainda vazio: o conteúdo é visto quando terminar de ser gravado
            except OSError:
                return
        old_name = self._moving.pop(cookie, None) if mask & _MOVED_TO else None
        if became_scrambled(path):
            try:
                info = os.lstat(path)
            except OSError:
                return
            self._scrambled[path] = (now, (info.st_dev, info.st_ino))
            if path in self._old_names:  # foi renomeado antes de ser embaralhado
                self._removed[self._old_names.pop(path)] = now
        else:
            self._scrambled.pop(path, None)
            if path in self._created and _has_content(path):
                del self._created[path]  # já há uma versão boa a perder
            if old_name is not None:  # só mudou de nome ou de pasta: não se perdeu
                self._removed.pop(old_name, None)
                self._old_names[path] = old_name

    def _damage(self) -> tuple[list[str], bool]:
        """Documentos perdidos, e se os sinais estão nas mesmas pastas, o que afasta coincidências."""
        in_place = [
            path for path in self._scrambled if is_document(path) and (path in self._removed or path not in self._created)
        ]
        counted = set(in_place)
        replacements = [path for path in self._scrambled if path not in counted]
        gone = [path for path in self._removed if path not in counted and not os.path.lexists(path)]
        folders = Counter(map(os.path.dirname, replacements))
        nearby = []
        for path in gone:
            if folders[os.path.dirname(path)] > 0:
                folders[os.path.dirname(path)] -= 1
                nearby.append(path)
        close = in_place + nearby
        if len(close) >= MIN_DAMAGED:
            return close, True
        elsewhere = [path for path in gone if path not in set(nearby)][: len(replacements) - len(nearby)]
        return close + elsewhere, False

    def _evaluate(self) -> None:
        now = time.monotonic()
        oldest = now - _WINDOW_SECONDS
        self._scrambled = {path: seen for path, seen in self._scrambled.items() if seen[0] > oldest}
        self._removed = {path: at for path, at in self._removed.items() if at > oldest}
        self._created = {path: at for path, at in self._created.items() if at > oldest}
        damaged, is_close = self._damage()
        if len(damaged) > self._last_count:
            # Só procura o programa quando um documento se perdeu: baixar arquivos cifrados é normal
            self._hot_until = now + _HOT_SECONDS
        self._last_count = len(damaged)
        if len(damaged) < MIN_DAMAGED:
            self._enough_since = None
            if self._held is not None:  # os arquivos novos já saíram dali, mas os documentos se perderam
                self._deliver(self._held)
            return
        self._enough_since = self._enough_since or now
        authors, is_certain = self._sampler.authors(inode for _at, inode in self._scrambled.values())
        if is_certain and not is_close:
            # Cofres cifrados gravam assim quando o usuário move documentos para eles; quem também leu
            # os originais é quem os está trocando
            replacers = self._sampler.replacers_of({*damaged, *self._removed}, authors)
            if replacers:
                authors = replacers
            else:
                is_certain = False
                if authors:
                    self._held = DamageReport(damaged, authors)
        if not (authors and is_certain) and now - self._enough_since < _AUTHOR_WAIT_SECONDS:
            return
        self._deliver(DamageReport(damaged, authors, is_certain))

    def _deliver(self, report: DamageReport) -> None:
        for forgotten in (self._scrambled, self._removed, self._created, self._moving, self._old_names, self._sampler):
            forgotten.clear()
        self._enough_since = None
        self._held = None
        self._last_count = 0
        self._hot_until = 0.0
        try:
            self._on_damage(report)
        except Exception:  # noqa: BLE001 - uma falha ao avisar não pode encerrar a vigia
            logging.getLogger(__name__).exception("Falha ao tratar documentos embaralhados")
