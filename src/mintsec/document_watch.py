"""Vigia as pastas pessoais e avisa quando vários documentos viram dados embaralhados.

Usa o inotify em uma linha de execução própria, sem privilégios. O inotify não diz quem gravou. Enquanto
há suspeita, ``/proc`` mostra quem está gravando os arquivos (reconhecidos pelo inode, que continua o mesmo
se eles forem renomeados), quem leu os documentos antes de serem trocados e quem gravou, a cada perda,
exatamente o tamanho do arquivo que tomou o lugar do documento.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import logging
import math
import os
import random
import select
import stat
import struct
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from operator import itemgetter
from typing import Any, NamedTuple

from mintsec.scrambled import became_scrambled, is_document

MIN_DAMAGED = 5  # um ou dois arquivos podem ser coincidência
_WINDOW_SECONDS = 120.0
_MAX_FOLDERS = 20_000
_MIN_SAMPLE_INTERVAL = 0.005
_MAX_SAMPLE_SHARE = 0.4  # parte de um núcleo que a procura pelo programa pode usar
_HOT_SECONDS = 3.0  # quanto tempo procurar o programa depois de cada arquivo suspeito, cada vez mais espaçado
_AUTHOR_WAIT_SECONDS = 1.5  # quanto esperar pelo programa depois de já haver dano suficiente
_MIN_EVIDENCE = 3  # menos arquivos do que isso, sem ver o programa gravando, podem ser coincidência
_MAX_NEWS_DELAY = 0.25  # segundos entre um arquivo ser fechado e a notícia disso ser lida, com o PC carregado
_MAX_SWAP_SECONDS = 3.0  # entre o documento sumir e o arquivo que o substitui surgir
_MAX_EVALUATION_SHARE = 0.25  # parte de um núcleo que a contagem dos danos pode usar, com milhares de arquivos
_MIN_WRITTEN = 1024  # entre duas olhadas, menos do que isso são mensagens entre programas, não arquivos
_MIN_WRITE_RATE = 64 * 1024  # bytes por segundo
_CLOSE_LOOK_SECONDS = 0.002  # quanto insistir em quem está gravando: cada arquivo fica aberto por um instante
_MAX_CLOSE_LOOK_FILES = 64  # com mais arquivos abertos do que isso, insistir sairia caro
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


class _Scrambled(NamedTuple):
    at: float  # quando surgiu nesta pasta, com este nome
    inode: Inode
    size: int
    changed: float  # pelo relógio dos arquivos
    written_at: float = 0.0  # quando se soube do conteúdo novo; não muda se o arquivo for renomeado depois
    document: str = ""  # o documento que ele era, se mudou de nome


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
    is_certain: bool = False  # há prova de que foram estes programas


def _read_status(path: str) -> bytes:
    """Lê um arquivo curto de ``/proc``. A procura lê centenas por vez, e ``open()`` custaria quase o dobro."""
    handle = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        return os.read(handle, 4096)
    finally:
        os.close(handle)


def _stat_fields(pid: int) -> list[str]:
    try:
        text = _read_status(f"/proc/{pid}/stat").decode("utf-8", "replace")
    except OSError:
        return []
    return text[text.rfind(")") + 2 :].split()  # o nome pode conter espaços e parênteses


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


def _acts_for_others(pid: int) -> bool:
    """Programas de cópia e os que atendem uma pasta (FUSE), como um cofre cifrado, gravam o que outros mandam.

    Pausar quem atende uma pasta travaria todos os programas que a usam.
    """
    with contextlib.suppress(OSError):
        if _read_status(f"/proc/{pid}/comm").decode("utf-8", "replace").strip() in _BACKUP_PROGRAMS:
            return True
        return any(os.path.realpath(f"/proc/{pid}/fd/{n}") == "/dev/fuse" for n in os.listdir(f"/proc/{pid}/fd"))
    return False


def _children(pid: int) -> list[int]:
    with contextlib.suppress(OSError):
        return list(map(int, _read_status(f"/proc/{pid}/task/{pid}/children").split()))
    return []


def _open_inodes(pid: int) -> set[Inode]:
    found = set()
    with contextlib.suppress(OSError):
        for number in os.listdir(f"/proc/{pid}/fd"):
            with contextlib.suppress(OSError):
                info = os.stat(f"/proc/{pid}/fd/{number}")
                found.add((info.st_dev, info.st_ino))
    return found


def _is_same_amount(amount: int, expected: int, files: int = 1) -> bool:
    """O mesmo tanto, com folga para o cabeçalho de cada arquivo e para o que mais o programa anote."""
    return expected <= amount <= expected + max(1024 * files, expected // 16)


def _is_encrypted_amount(read: int, written: int, files: int) -> bool:
    """O tanto gravado é o que foi lido, embaralhado: leva um cabeçalho por arquivo, e em base64 fica um terço maior."""
    return any(0 < written - size <= 1024 * files for size in (read, read * 4 // 3))


def _moved_path(path: str, old: str, new: str) -> str:
    """O nome atual do arquivo, depois que a pasta ``old`` passou a se chamar ``new``."""
    return new + path[len(old) :] if path.startswith(f"{old}/") else path


def _named_after(path: str, documents: dict[str, str]) -> str:
    """O documento que deu nome a este arquivo: ``foto.jpg.enc`` e ``foto.enc`` vêm de ``foto.jpg``.

    ``documents``: cada um pelo nome completo e pelo nome sem a extensão.
    """
    base, extension = os.path.splitext(path)
    while extension and base not in documents:
        base, extension = os.path.splitext(base)
    return documents[base] if extension else ""


def _has_content(path: str) -> bool:
    try:
        return os.lstat(path).st_size > 0
    except OSError:
        return False


class _WriterSampler:
    """Descobre quais programas do usuário estão trocando o conteúdo dos arquivos."""

    def __init__(self) -> None:
        self.since = math.inf  # instante do primeiro dano, pelo relógio dos arquivos
        self.looked_at = 0.0
        self._totals: dict[int, tuple[int, int, float]] = {}  # bytes lidos e gravados pelo processo, e quando se viu
        self._initial: dict[int, int] = {}  # gravados até a primeira; quem começou depois não aparece aqui
        self._skipped: set[int] = set()  # processos de outros usuários, ou que não deu para ler na primeira
        self._writes: Counter[int] = Counter()  # em quantas olhadas o processo tinha gravado algo desde a anterior
        # Os arquivos que o programa tinha abertos na última vez em que foi examinado, e até onde tinha ido em cada um
        self._open: dict[ProcessRef, tuple[float, dict[tuple[str, Inode], int]]] = {}
        self.parents: dict[ProcessRef, ProcessRef] = {}
        self.sizes: dict[str, int] = {}  # documento visto em leitura, ainda sem dano -> tamanho
        self._readers: dict[str, set[ProcessRef]] = {}  # documento -> quem o tinha aberto para leitura
        self.writers: dict[Inode, set[ProcessRef]] = {}
        # Dos dois acima, quem trabalhou no arquivo durante a procura: mantê-lo aberto não prova nada
        self._read: dict[str, set[ProcessRef]] = {}
        self._worked: dict[Inode, dict[ProcessRef, tuple[float, float]]] = {}  # e entre quando e quando
        self._gains: dict[int, tuple[tuple[int, int, float], ...]] = {}  # quem gravou entre as duas últimas olhadas
        # Quem gravou exatamente o que surgiu, e quanto; zero se o que leu não combina com ter embaralhado aquilo
        self._matches: dict[ProcessRef, dict[tuple[Inode, ...], int]] = {}

    def sample(self, arrivals: Collection[_Scrambled] = ()) -> None:
        """Olha os programas do usuário. ``arrivals``: os arquivos embaralhados que surgiram até agora."""
        self._compare_amounts(arrivals)
        previous, self.looked_at = self.looked_at, time.monotonic()
        is_first = not self._initial  # se a anterior falhou, por falta de descritores, todos pareceriam novos
        # Metade do menor arquivo já basta para examinar o programa: a olhada pode cair no meio da gravação
        busy = max(_MIN_WRITTEN, (self.looked_at - previous) * _MIN_WRITE_RATE)
        busy = min([busy, *(arrival.size / 2 for arrival in arrivals)])
        uid, own = os.getuid(), os.getpid()
        watched = []  # os que vale a pena olhar de novo em seguida
        for name in filter(str.isdigit, os.listdir("/proc")):
            pid = int(name)
            if pid == own or pid in self._skipped:
                continue
            before = self._totals.get(pid)
            try:
                if before is None and os.stat(f"/proc/{pid}").st_uid != uid:
                    self._skipped.add(pid)
                    continue
                fields = _read_status(f"/proc/{pid}/io").split()
                read, written = int(fields[1]), int(fields[3])  # incluem os dos processos que ele iniciou e já acabaram
                self._totals[pid] = (read, written, time.time())
                if is_first:  # examinar os arquivos de todos levaria tempo demais
                    self._initial[pid] = written
                    continue
                gained = 0 if before is None else written - before[1]
                if gained > 0:
                    self._writes[pid] += 1
                    if gained >= _MIN_WRITTEN:
                        self._gains[pid] = (before, self._totals[pid])
                if gained < busy and pid in self._initial:
                    continue  # quem começou durante a procura pode gravar só no fim, e acabar logo: é sempre examinado
                if self._note_open_files(pid, previous if before is None else None) <= _MAX_CLOSE_LOOK_FILES:
                    watched.append(pid)
            except (OSError, IndexError, ValueError):
                if is_first:
                    self._skipped.add(pid)
        deadline = time.monotonic() + _CLOSE_LOOK_SECONDS
        while watched and time.monotonic() < deadline:
            for pid in watched:
                with contextlib.suppress(OSError):
                    self._note_open_files(pid)
                for child in _children(pid):  # um processo por arquivo: cada um dura poucos milissegundos
                    if child not in self._initial:
                        with contextlib.suppress(OSError):
                            self._note_open_files(child, self.looked_at)

    def _compare_amounts(self, arrivals: Iterable[_Scrambled]) -> None:
        """Compara o que cada programa gravou entre as duas últimas olhadas com o que surgiu nesse intervalo.

        Só agora, porque a notícia de um arquivo pode chegar no meio da olhada. Quem embaralha lê o original, um
        pouco menor do que o resultado. Quem copia ou envia o que mudou lê pelo menos tudo o que grava, e quem recebe
        em blocos pode ter lido muito mais ou muito menos. Num ataque sem pausas, porém, o que o autor leu já pode ser
        o documento seguinte.
        """
        gains, self._gains = self._gains, {}
        if not gains:
            return
        oldest = min(before[2] for before, _after in gains.values())
        recent = [arrival for arrival in arrivals if arrival.changed > oldest]
        for pid, ((read_before, written_before, start), (read, written, end)) in gains.items():
            sizes = {arrival.inode: arrival.size for arrival in recent if start < arrival.changed <= end}
            expected = sum(sizes.values())
            if expected >= _MIN_WRITTEN and _is_same_amount(written - written_before, expected, len(sizes)):
                ref = process_ref(pid)
                if ref is not None:
                    is_encrypted = _is_encrypted_amount(read - read_before, expected, len(sizes))
                    self._matches.setdefault(ref, {})[tuple(sizes)] = expected if is_encrypted else 0

    def _note_open_files(self, pid: int, started_after: float | None = None) -> int:
        """Anota os arquivos em gravação e os documentos em leitura; devolve quantos arquivos o programa tem abertos.

        ``started_after``: instante da olhada em que ele ainda não existia; o que tem aberto é recente.
        """
        numbers = os.listdir(f"/proc/{pid}/fd")
        now = time.monotonic()
        ref = process_ref(pid)
        if ref is None:
            return 0
        if ref not in self.parents:
            parent = process_ref(parent_pid(pid))
            if parent is not None:
                self.parents[ref] = parent
        is_known = ref in self._open
        examined_at, before = self._open.get(ref, (started_after, {}))
        # Sem tê-lo examinado há pouco, não dá para saber quando ele abriu o que tem aberto
        is_recent = examined_at is not None and now - examined_at < _HOT_SECONDS
        inherited: set[Inode] | None = None
        now_open: dict[tuple[str, Inode], int] = {}
        for number in numbers:
            try:
                info = os.stat(f"/proc/{pid}/fd/{number}")
                if not stat.S_ISREG(info.st_mode):
                    continue
                fields = _read_status(f"/proc/{pid}/fdinfo/{number}").split()
                position, flags = int(fields[1]), int(fields[3], 8)
                inode = (info.st_dev, info.st_ino)
                document = ""
                if flags & os.O_ACCMODE != os.O_RDONLY:
                    if flags & os.O_APPEND:
                        continue  # acrescentar linhas a um registro não embaralha o que já havia nele
                    self.writers.setdefault(inode, set()).add(ref)
                else:
                    document = os.readlink(f"/proc/{pid}/fd/{number}").removesuffix(" (deleted)")
                    if not is_document(document) or info.st_ctime >= self.since:
                        continue  # quem lê o que já mudou, como um indexador, só está reagindo
                    self.sizes[document] = info.st_size
                    self._readers.setdefault(document, set()).add(ref)
                now_open[number, inode] = position
                if (number, inode) in before:
                    has_worked = position != before[number, inode]
                else:
                    has_worked = is_recent
                    if has_worked and not is_known and ref in self.parents:
                        inherited = _open_inodes(self.parents[ref].pid) if inherited is None else inherited
                        has_worked = inode not in inherited  # recebeu o arquivo já aberto de quem o iniciou
                if has_worked and document:
                    self._read.setdefault(document, set()).add(ref)
                elif has_worked:
                    # A notícia do que ele gravou só vem quando o fechar. Um editor abre o documento e fica nele, na
                    # posição zero
                    self._note_work(ref, inode, now, math.inf if position else now + _HOT_SECONDS)
            except (OSError, IndexError, ValueError):
                continue
        self._note_closed_files(ref, now, {inode for _number, inode in now_open})
        self._open[ref] = (now, now_open)
        return len(numbers)

    def _note_closed_files(self, ref: ProcessRef, now: float, still_open: set[Inode]) -> None:
        """Quem grava um arquivo o fecha logo depois. O que ele mudou depois disso é obra de outro programa."""
        examined_at, before = self._open.get(ref, (now, {}))
        for (_number, inode), position in before.items():
            if inode in still_open or ref not in self.writers.get(inode, ()):
                continue
            if position or ref in self._worked.get(inode, ()):  # senão, é um editor que só o mantinha aberto
                self._note_work(ref, inode, examined_at, now + _MAX_NEWS_DELAY)

    def _note_work(self, ref: ProcessRef, inode: Inode, start: float, end: float) -> None:
        spans = self._worked.setdefault(inode, {})
        known_start, known_end = spans.get(ref, (start, end))
        # Se o fechou e só o abriu de novo mais tarde, o que mudou nesse meio-tempo não é obra dele
        spans[ref] = (known_start if start <= known_end else start, end)

    @property
    def by_path(self) -> tuple[dict[str, Any], ...]:
        """O que se guarda pelo nome do documento, e precisa acompanhar uma pasta que muda de nome."""
        return self.sizes, self._readers, self._read

    def _starters(self, children: Iterable[ProcessRef]) -> list[ProcessRef]:
        """Quem iniciou vários destes: com um processo para cada arquivo, o suspeito é o programa principal."""
        counts = Counter(self.parents[ref] for ref in set(children) if ref in self.parents)
        return [ref for ref, count in counts.items() if count >= _MIN_EVIDENCE]

    def authors(self, damaged: Collection[_Scrambled]) -> tuple[list[ProcessRef], bool]:
        """Programas que gravaram os arquivos, e se há certeza disso.

        Há certeza sobre quem foi visto trabalhando em dois deles quando mudaram e sobre quem iniciou três
        processos que os gravavam.
        """
        worked = Counter(
            ref
            for entry in damaged
            for ref, (start, end) in self._worked.get(entry.inode, {}).items()
            if start <= entry.written_at <= end
        )
        certain = self._starters(worked)
        certain += [
            ref for ref, count in worked.items() if count >= 2 and self._writes[ref.pid] and ref not in certain
        ]
        if certain:
            return certain, True
        holding = Counter(ref for entry in damaged for ref in self.writers.get(entry.inode, ()))
        return [ref for ref, count in holding.items() if count >= 2], False

    def matching(self, inodes: set[Inode]) -> list[ProcessRef]:
        """Quem gravou exatamente o que tomou o lugar dos documentos, com três tamanhos diferentes, e pouco além disso.

        Um jogo grava sem parar e às vezes acerta o tamanho.
        """
        found = []
        for ref, groups in self._matches.items():
            same = [size for group, size in groups.items() if size and inodes.issuperset(group)]
            does_little_else = self._writes[ref.pid] < 2 * len(same)
            if len(set(same)) >= _MIN_EVIDENCE and does_little_else and not _acts_for_others(ref.pid):
                found.append(ref)
        return found

    def readers_of(self, replaced: dict[str, int], inodes: set[Inode]) -> list[ProcessRef]:
        """Quem leu vários destes documentos e gravou o que tomou o lugar deles (``inodes``).

        É o que resta de quem lê o arquivo inteiro e o fecha antes de gravar: quase nunca é visto gravando. Um
        antivírus também lê os documentos um a um, mas não grava nada. Uma cópia grava o mesmo tanto, mas em outro
        lugar: é preciso ao menos um sinal de que o programa gravou um dos arquivos novos.
        """
        read_by: dict[ProcessRef, set[str]] = {}
        for path in replaced:
            for ref in self._read.get(path, ()):
                read_by.setdefault(ref, set()).add(path)
        found = {ref: paths for ref, paths in read_by.items() if len(paths) >= _MIN_EVIDENCE}
        if not found:
            for starter in self._starters(read_by):
                children = [paths for ref, paths in read_by.items() if self.parents.get(ref) == starter]
                found[starter] = set().union(*children)
        writing = {ref for inode in inodes for ref in self.writers.get(inode, ())}
        writing |= {self.parents[ref] for ref in writing if ref in self.parents}
        writing |= {ref for ref, groups in self._matches.items() if any(map(inodes.issuperset, groups))}
        return [ref for ref in writing if ref in found and self._gained(ref) >= sum(map(replaced.get, found[ref]))]

    def _gained(self, ref: ProcessRef) -> int:
        """Quanto o programa gravou desde a primeira olhada."""
        return self._totals.get(ref.pid, (0, 0, 0.0))[1] - self._initial.get(ref.pid, 0)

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
        return [ref for ref in among if gone[ref] >= max(2, kept[ref]) and not _acts_for_others(ref.pid)]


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
        self._scrambled: dict[str, _Scrambled] = {}
        self._removed: dict[str, float] = {}
        self._created: dict[str, float] = {}
        # Número da mudança de nome -> quando, nome antigo e o que se sabia do arquivo
        self._moving: dict[int, tuple[float, str, _Scrambled | None]] = {}
        self._old_names: dict[str, tuple[float, str]] = {}
        self._next_cleanup = 0.0
        self._sampler = _WriterSampler()
        self._enough_since: float | None = None
        self._counted: set[str] = set()  # documentos perdidos na última contagem
        self._last_loss = -math.inf  # sem documento atingido há pouco, arquivos opacos são só downloads
        self._next_evaluation = math.inf
        self._may_evaluate_at = 0.0
        self._hot_until = 0.0
        self._interval = _MIN_SAMPLE_INTERVAL
        self._next_look = math.inf  # sem suspeita, não há o que procurar
        self._may_look_at = 0.0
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
        poller = select.poll()
        poller.register(self._handle, select.POLLIN)
        poller.register(self._wake_read, select.POLLIN)
        while not self._stopping.is_set():
            wait = min(self._next_look, self._next_evaluation) - time.monotonic()
            if poller.poll(None if wait == math.inf else max(0, math.ceil(wait * 1000))):
                self._read_events()
            if time.monotonic() >= self._next_evaluation:
                self._evaluate()
            if time.monotonic() >= self._next_look:
                self._look_for_author()

    def _look_for_author(self) -> None:
        """Olha os programas logo depois de cada perda e, enquanto nada mais se perde, cada vez mais espaçado."""
        if time.monotonic() - self._sampler.looked_at > _WINDOW_SECONDS:
            self._sampler = _WriterSampler()  # os contadores são de outro caso
        entries = self._scrambled.values()
        self._sampler.since = min([self._sampler.since, *(entry.changed for entry in entries)])
        before = time.thread_time()
        with contextlib.suppress(OSError):  # sem descritores livres, por exemplo: fica para a próxima
            self._sampler.sample(entries)
        now, rest = time.monotonic(), (time.thread_time() - before) * (1 / _MAX_SAMPLE_SHARE - 1)
        self._interval = max(self._interval, rest)
        # Num ritmo fixo, todas as olhadas podem cair no mesmo ponto do ciclo do ataque, com o arquivo já fechado
        variation = random.uniform(0.5, 1.5)
        self._may_look_at = now + rest * variation
        self._next_look = now + self._interval * variation
        if self._next_look >= self._hot_until:
            self._next_look = math.inf
        self._interval *= 3
        if self._enough_since is not None:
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
        if time.monotonic() - self._last_loss >= _WINDOW_SECONDS:
            self._counted = set()  # a próxima perda começa um caso novo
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
                    self._on_folder_event(path, mask, cookie)
                else:
                    self._on_file_event(path, mask, cookie)
        now = time.monotonic()
        if now >= self._next_cleanup and self._enough_since is None:  # com um aviso por dar, nada pode sumir
            self._forget_old(now - _WINDOW_SECONDS)
            self._next_cleanup = now + _WINDOW_SECONDS / 10
        if self._enough_since is not None or (self._scrambled and now - self._last_loss < _WINDOW_SECONDS):
            self._next_evaluation = min(self._next_evaluation, max(now, self._may_evaluate_at))

    def _forget_old(self, oldest: float) -> None:
        self._scrambled = {path: entry for path, entry in self._scrambled.items() if entry.at > oldest}
        self._removed = {path: at for path, at in self._removed.items() if at > oldest}
        self._created = {path: at for path, at in self._created.items() if at > oldest}
        self._old_names = {path: known for path, known in self._old_names.items() if known[0] > oldest}
        self._moving = {cookie: known for cookie, known in self._moving.items() if known[0] > oldest}

    def _on_folder_event(self, path: str, mask: int, cookie: int) -> None:
        name = os.path.basename(path)
        if mask & _MOVED_TO and cookie in self._moving:
            self._follow_renamed_folder(self._moving.pop(cookie)[1], path)
        if mask & _MOVED_FROM:
            self._moving[cookie] = (time.monotonic(), path, None)
            for watch, folder in list(self._folders.items()):
                if folder == path or folder.startswith(f"{path}/"):
                    _libc.inotify_rm_watch(self._handle, watch)
                    self._folders.pop(watch, None)
        elif mask & (_CREATE | _MOVED_TO) and not name.startswith(".") and name not in _SKIPPED_FOLDERS:
            self._watch_tree(path)

    def _follow_renamed_folder(self, old: str, new: str) -> None:
        """O que se sabe dos arquivos da pasta vale para o nome novo: com o antigo, todos pareceriam ter sumido."""
        for path, entry in self._scrambled.items():
            if entry.document:
                self._scrambled[path] = entry._replace(document=_moved_path(entry.document, old, new))
        for path, (at, name) in self._old_names.items():
            self._old_names[path] = (at, _moved_path(name, old, new))
        for known in (self._scrambled, self._removed, self._created, self._old_names, *self._sampler.by_path):
            for path in [path for path in known if path.startswith(f"{old}/")]:
                known[_moved_path(path, old, new)] = known.pop(path)
        self._counted = {_moved_path(path, old, new) for path in self._counted}
        if self._held is not None:
            self._held.paths = [_moved_path(path, old, new) for path in self._held.paths]

    def _on_file_event(self, path: str, mask: int, cookie: int) -> None:
        now = time.monotonic()
        if mask & (_DELETE | _MOVED_FROM):
            entry = self._scrambled.pop(path, None)
            first_name = self._old_names.pop(path, (now, path))[1]  # pode ter mudado de nome mais de uma vez
            if self._created.pop(path, None) is not None:
                first_name = ""  # nunca teve uma versão boa a perder
            if is_document(first_name):
                self._removed[first_name] = self._last_loss = now
            if mask & _MOVED_FROM and (entry is not None or is_document(first_name)):
                self._moving[cookie] = (now, first_name, entry)
            return
        if mask & _CREATE:
            self._created[path] = now
            try:
                if os.lstat(path).st_nlink < 2:
                    return  # ainda vazio: o conteúdo é visto quando terminar de ser gravado
            except OSError:
                return
        _at, old_name, moved = self._moving.pop(cookie, (now, "", None)) if mask & _MOVED_TO else (now, "", None)
        if became_scrambled(path):
            try:
                info = os.lstat(path)
            except OSError:
                return
            inode = (info.st_dev, info.st_ino)
            known = self._scrambled.get(path)
            if known is not None and known[1:4] == (inode, info.st_size, info.st_ctime):
                return  # nada mudou: outro programa, que o tinha aberto, o fechou
            written_at = moved.written_at if moved is not None and moved.inode == inode else now
            if known is not None and known.inode != inode:
                known = None  # outro arquivo tomou este nome
            before = moved or known
            document = (before.document if before is not None else "") or (old_name if is_document(old_name) else "")
            if path in self._old_names:  # foi renomeado antes de ser embaralhado
                document = self._old_names.pop(path)[1]
            if document:
                self._removed[document] = self._last_loss = now
            self._scrambled[path] = _Scrambled(now, inode, info.st_size, info.st_ctime, written_at, document)
            if is_document(path):
                self._last_loss = now
        else:
            self._scrambled.pop(path, None)
            if path in self._created and _has_content(path):
                del self._created[path]  # já há uma versão boa a perder
            if is_document(old_name):  # só mudou de nome ou de pasta: não se perdeu
                self._removed.pop(old_name, None)
                self._old_names[path] = (now, old_name)

    def _is_in_place(self, path: str) -> bool:
        """O próprio documento mudou, em vez de surgir um arquivo novo."""
        return is_document(path) and (path in self._removed or path not in self._created)

    def _damage(self) -> tuple[list[str], bool]:
        """Documentos perdidos, e se os sinais estão nas mesmas pastas, o que afasta coincidências."""
        in_place = [path for path in self._scrambled if self._is_in_place(path)]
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

    def _replaced(self) -> dict[str, int]:
        """Documentos lidos durante a procura que deram lugar a dados embaralhados, com o tamanho que tinham.

        Só contam os que mudaram no lugar ou sumiram quase junto com a chegada de um arquivo do mesmo tamanho na
        mesma pasta. Levar documentos de onde estão chegando arquivos opacos não é um ataque.
        """
        arrivals: dict[tuple[str, int], list[int]] = {}
        for path, entry in self._scrambled.items():
            arrivals.setdefault((os.path.dirname(path), int(entry.at)), []).append(entry.size)
        replaced = {}
        for path, size in self._sampler.sizes.items():
            new_sizes = []
            if path in self._scrambled:
                new_sizes = [self._scrambled[path].size]
            elif path in self._removed:
                folder, at = os.path.dirname(path), int(self._removed[path])
                new_sizes = [new for shift in (-1, 0, 1) for new in arrivals.get((folder, at + shift), ())]
            if any(_is_same_amount(new, size) for new in new_sizes):
                replaced[path] = size
        return replaced

    def _replacements(self) -> tuple[set[Inode], set[Inode]]:
        """Os documentos embaralhados, inclusive com outro nome, e os arquivos novos que tomaram o lugar de um deles.

        Quem troca documentos costuma gravar o arquivo novo e só então apagar o original. Na ordem contrária, vale
        um de cada vez: apagar vários documentos e depois receber vários arquivos opacos é só uma arrumação.
        """
        changed, replacements = set(), set()
        known = {*self._scrambled, *(entry.document for entry in self._scrambled.values())}
        gone = {path: at for path, at in self._removed.items() if path not in known}
        by_name = {os.path.splitext(path)[0]: path for path in gone} | {path: path for path in gone}
        events: dict[str, list[tuple[float, Inode | None]]] = {}
        for path, entry in self._scrambled.items():
            document = _named_after(path, by_name)
            if entry.document or self._is_in_place(path):
                changed.add(entry.inode)
            elif entry.written_at <= gone.get(document, -math.inf) and not os.path.lexists(document):
                # Quem troca um documento só o apaga com o novo já pronto. Numa limpeza, o que chega vem depois
                changed.add(entry.inode)
                del gone[document]
            else:
                events.setdefault(os.path.dirname(path), []).append((entry.at, entry.inode))
        for path, at in gone.items():
            events.setdefault(os.path.dirname(path), []).append((at, None))
        for folder in events.values():
            unpaired: deque[tuple[float, Inode]] = deque()  # arquivos novos, à espera de um documento sumir
            removed_at = -math.inf
            for at, inode in sorted(folder, key=itemgetter(0)):
                while unpaired and at - unpaired[0][0] > _MAX_SWAP_SECONDS:
                    unpaired.popleft()
                if inode is None and unpaired:
                    replacements.add(unpaired.popleft()[1])
                elif inode is None:
                    removed_at = at
                elif at - removed_at <= _MAX_SWAP_SECONDS:
                    replacements.add(inode)
                    removed_at = -math.inf
                else:
                    unpaired.append((at, inode))
        return changed, replacements

    def _evaluate(self) -> None:
        self._next_evaluation = math.inf
        before = time.thread_time()
        damaged, is_close = self._damage()
        now = time.monotonic()
        self._may_evaluate_at = now + (time.thread_time() - before) * (1 / _MAX_EVALUATION_SHARE - 1)
        if not self._counted.issuperset(damaged):
            # Só procura o programa quando um documento se perdeu: baixar arquivos cifrados é normal
            self._hot_until = now + _HOT_SECONDS
            self._interval = _MIN_SAMPLE_INTERVAL
            self._next_look = max(now, self._may_look_at)
        self._counted = set(damaged)
        if len(damaged) < MIN_DAMAGED:
            self._enough_since = None
            if self._held is not None:  # os arquivos novos já saíram dali; os documentos voltaram?
                lost = [path for path in self._held.paths if not _has_content(path) or became_scrambled(path)]
                if len(lost) >= MIN_DAMAGED:
                    self._deliver(DamageReport(lost, self._held.processes))
                self._held = None
            return
        self._enough_since = self._enough_since or now
        self._next_evaluation = now + 0.1  # há um aviso por dar
        changed, replacements = self._replacements()
        everything = self._scrambled.values()
        authors, is_certain = self._sampler.authors([entry for entry in everything if entry.inode in changed])
        if not is_certain:
            # Quem só recebe arquivos, ou guarda num cofre o que o usuário move para lá, também é visto gravando. Quem
            # os está trocando leu os documentos que sumiram
            inodes = changed | replacements
            involved = [entry for entry in everything if not is_close or entry.inode in inodes]
            lost = {*damaged, *self._removed}
            authors, was_writing = self._sampler.authors(involved)
            replacers = self._sampler.replacers_of(lost, authors) if was_writing else []
            if is_close and not replacers:
                replacers = self._sampler.replacers_of(lost, self._sampler.readers_of(self._replaced(), inodes))
                matching = self._sampler.matching(inodes)
                replacers = replacers or (matching if len(matching) == 1 else [])
                authors = authors or matching  # não dá para saber qual deles
            authors, is_certain = replacers or authors, bool(replacers)
        if not (authors and is_certain) and now - self._enough_since < _AUTHOR_WAIT_SECONDS:
            if authors:
                self._held = DamageReport(damaged, authors)
            return
        self._deliver(DamageReport(damaged, authors, is_certain))

    def _deliver(self, report: DamageReport) -> None:
        for forgotten in (self._scrambled, self._removed, self._created, self._moving, self._old_names):
            forgotten.clear()
        self._sampler = _WriterSampler()
        self._enough_since = None
        self._held = None
        self._counted = set()
        self._last_loss = -math.inf
        self._next_look = self._next_evaluation = math.inf
        try:
            self._on_damage(report)
        except Exception:  # noqa: BLE001 - uma falha ao avisar não pode encerrar a vigia
            logging.getLogger(__name__).exception("Falha ao tratar documentos embaralhados")
