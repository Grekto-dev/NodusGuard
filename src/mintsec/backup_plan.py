"""O que entra nas cópias pessoais, o que fica de fora e quanto isso ocupa na origem."""

from __future__ import annotations

import heapq
import math
import os
import re
import stat
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from typing import Any

from mintsec.user_dirs import user_dirs

DEFAULT_LIMIT_GB = 20
KEEP_PERIODS = ("last", "daily", "weekly", "monthly", "yearly")
MAX_ROOTS = 100
MAX_EXCLUDED = 5000

# Opções que o modo recomendado define e o manual deixa livres
PLAN_DEFAULTS: dict[str, Any] = {
    "include_paths": [],  # vazio = documentos, área de trabalho e imagens
    "exclude_paths": [],
    "exclude_types": [],
    "exclude_patterns": [],
    "skip_hidden": False,
    "skip_rebuildable": True,
    "max_file_mb": 0,
    "cross_mounts": False,
    "limit_gb": DEFAULT_LIMIT_GB,  # 0 = sem limite além do espaço livre
    "reserve_gb": 0,  # 0 = automático
    "when_full": "delete_oldest",
    "retention": "balanced",
    "keep": {"last": 0, "daily": 7, "weekly": 4, "monthly": 6, "yearly": 0},  # só com retention="custom"
    "compression": "max",
    "schedule_days": 7,
    "skip_on_battery": False,
}

RETENTION_POLICIES: dict[str, dict[str, int]] = {
    "all": {},  # só apaga se faltar espaço
    "minimal": {"last": 2},
    "balanced": {"daily": 7, "weekly": 4},
    "long": {"daily": 7, "weekly": 4, "monthly": 12},
}

# Pastas que programas recriam sozinhos: ocupam muito, mudam sempre e não são trabalho do usuário.
REBUILDABLE_PATTERNS = (
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "*.pyc",
    ".cache",
    ".gradle",
    ".tox",
    "*.blend1",
    "*.part",
    "*.crdownload",
    ".Trash-*",
    "lost+found",
)

FILE_TYPES: dict[str, tuple[str, ...]] = {
    "videos": ("mp4", "mkv", "avi", "mov", "webm", "wmv", "flv", "m4v", "mpg", "mpeg", "vob"),
    "music": ("mp3", "flac", "wav", "ogg", "opus", "m4a", "aac", "wma"),
    "disk_images": ("iso", "img", "vdi", "vmdk", "qcow2", "vhd", "vhdx", "ova"),
    "archives": ("zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst"),
    "installers": ("deb", "rpm", "exe", "msi", "appimage", "flatpak", "dmg", "apk"),
    "ai_models": ("safetensors", "ckpt", "gguf", "pt", "pth", "onnx"),
    "temporary": ("tmp", "temp", "log", "bak"),
}
_TYPE_BY_EXTENSION = {ext: name for name, extensions in FILE_TYPES.items() for ext in extensions}
_GLOB_CHARS_RE = re.compile(r"([\\*?\[\]])")
_CACHE_TAG = b"Signature: 8a477f597d28d172789f06886806bc55"


def literal_pattern(path: str) -> str:
    """Impede que colchetes e asteriscos em nomes de arquivo virem curingas do restic."""
    return _GLOB_CHARS_RE.sub(r"\\\1", path)


def clean_pattern(raw: Any) -> str:
    """Valida uma regra de nome do usuário, em que só ``*`` e ``?`` são curingas."""
    pattern = str(raw).strip()
    if not pattern or "/" in pattern or not pattern.isprintable() or not pattern.strip("*?."):
        raise ValueError(f"Regra de nome inválida: {raw}")
    return pattern


def is_inside(path: str, parent: str) -> bool:
    """``path`` é ``parent`` ou está dentro dele."""
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _name_regex(patterns: Iterable[str], flags: int = 0) -> re.Pattern[str]:
    parts = [re.escape(p).replace(r"\*", ".*").replace(r"\?", ".") for p in patterns]
    return re.compile("|".join(f"(?:{part})" for part in parts) or r"(?!)", flags | re.DOTALL)


@dataclass
class SourceSelection:
    """O que entra na cópia e o que fica de fora."""

    paths: list[str]
    skip_rebuildable: bool = True
    max_file_bytes: int = 0
    excluded: list[str] = field(default_factory=list)
    file_types: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)
    skip_hidden: bool = False
    cross_mounts: bool = True

    def _exact_names(self) -> list[str]:
        return [*(REBUILDABLE_PATTERNS if self.skip_rebuildable else ()), *([".*"] if self.skip_hidden else [])]

    def _any_case_names(self) -> list[str]:
        return [*(f"*.{ext}" for name in self.file_types for ext in FILE_TYPES[name]), *self.patterns]

    @cached_property
    def skips_caches(self) -> bool:
        """Deixar de fora pastas marcadas como cache, sem com isso tirar uma pasta escolhida dentro delas."""
        above = {str(parent) for path in self.paths for parent in Path(path).parents}
        return self.skip_rebuildable and not any(_is_tagged_cache(folder) for folder in above)

    def arguments(self) -> list[str]:
        args = ["--exclude-caches"] if self.skips_caches else []
        if not self.cross_mounts:
            args.append("--one-file-system")
        if self.max_file_bytes > 0:
            args.append(f"--exclude-larger-than={self.max_file_bytes}")
        for root in self.paths:
            # Presas à pasta escolhida: soltas, valeriam também para as pastas acima dela, e
            # escolher algo dentro de "venv" deixaria tudo de fora
            base = literal_pattern(root.rstrip("/"))
            args += [f"--exclude={base}/**/{name}" for name in self._exact_names()]
            args += [f"--iexclude={base}/**/{re.sub(r'([\\\[\]])', r'\\\1', name)}" for name in self._any_case_names()]
        args += [f"--exclude={literal_pattern(path)}" for path in self.excluded]
        return [*args, "--", *self.paths]

    @cached_property
    def _exact_regex(self) -> re.Pattern[str]:
        return _name_regex(self._exact_names())

    @cached_property
    def _any_case_regex(self) -> re.Pattern[str]:
        return _name_regex(self._any_case_names(), re.IGNORECASE)

    def leaves_out(self, name: str) -> bool:
        """Alguma regra de nome deixa este item de fora?"""
        return bool(self._exact_regex.fullmatch(name) or self._any_case_regex.fullmatch(name))


class PathChoice:
    """Itens marcados e desmarcados numa árvore de pastas.

    Uma pasta marcada inclui tudo o que está ou vier a estar nela, menos o que foi desmarcado.
    Um link para outra pasta só leva o conteúdo dela se ele próprio for marcado: dentro de uma pasta
    marcada, o restic guarda apenas o link. ``linked`` são links marcados junto com a pasta que os
    contém, como Documentos quando fica em outro disco.
    Com ``splits``, desmarcar algo troca a pasta pelos demais itens dela, sem guardar exclusões.
    """

    def __init__(
        self,
        roots: Iterable[str],
        excluded: Iterable[str] = (),
        *,
        splits: bool = False,
        is_link: Callable[[str], bool] = lambda _path: False,
        linked: Iterable[str] = (),
    ) -> None:
        self._splits = splits
        self._is_link = cache(is_link)
        self._linked = list(linked)
        self.roots: set[str] = set()
        self.excluded: set[str] = set()
        for path in sorted(set(roots), key=len):
            if not self._is_covered(path):
                self.roots.add(path)
        for path in sorted(set(excluded), key=len):
            if path not in self.roots and self._is_covered(os.path.dirname(path)):
                self.excluded.add(path)
        self._index()

    def _index(self) -> None:
        """Pastas acima de algo marcado ou desmarcado: evita percorrer milhares de itens a cada consulta."""
        self._above_roots = _parents_of(self.roots)
        self._above_excluded = _parents_of(self.excluded)

    def _is_covered(self, path: str) -> bool:
        return self._covering_root(path) is not None

    def _reach(self, path: str) -> Iterable[str]:
        """O próprio item e as pastas acima dele cuja escolha vale para ele: não atravessa links."""
        while True:
            yield path
            parent = os.path.dirname(path)
            if parent == path or self._is_link(path):
                return
            path = parent

    def _covering_root(self, path: str) -> str | None:
        decided = next((item for item in self._reach(path) if item in self.excluded or item in self.roots), None)
        return decided if decided in self.roots else None

    def root_of(self, excluded: str) -> str | None:
        """Pasta marcada de onde este item foi retirado."""
        return self._covering_root(os.path.dirname(excluded))

    def state(self, path: str) -> str:
        """"all", "some" ou "none"."""
        if self._is_covered(path):
            return "some" if path in self._above_excluded else "all"
        return "some" if path in self._above_roots else "none"

    def _forget_below(self, path: str) -> None:
        kept = {root for root in self.roots if not is_inside(root, path) or self._has_link_between(path, root)}
        self.excluded = {
            gone
            for gone in self.excluded
            if not is_inside(gone, path) or any(is_inside(gone, root) and root != path for root in kept - {path})
        }
        self.roots = kept

    def _has_link_between(self, folder: str, path: str) -> bool:
        current = path
        while current != folder:
            if self._is_link(current):
                return True
            current = os.path.dirname(current)
        return False

    def include(self, path: str, list_children: Callable[[str], Iterable[str]]) -> None:
        blocker = next((item for item in self._reach(path) if item in self.excluded or item in self.roots), None)
        if blocker in self.excluded:
            # O restic não volta a entrar numa pasta excluída: em vez dela, exclui o que há em volta
            self.excluded.discard(blocker)
            self.excluded |= _around(blocker, path, list_children)
        elif self._is_covered(path):
            self.excluded = {gone for gone in self.excluded if not is_inside(gone, path)}
        else:
            self._forget_below(path)
            self.roots.add(path)
        self.roots |= {link for link in self._linked if is_inside(link, path) and not self._is_covered(link)}
        self._index()

    def leave_out(self, path: str, list_children: Callable[[str], Iterable[str]]) -> None:
        root = self._covering_root(path)
        if root is None or root == path:
            self.roots = {r for r in self.roots if not is_inside(r, path)}
            self.excluded = {e for e in self.excluded if self._is_covered(os.path.dirname(e))}
        elif self._splits:
            self.roots.discard(root)
            self.roots |= _around(root, path, list_children)
        else:
            self.roots = {r for r in self.roots if not is_inside(r, path)}
            self.excluded = {e for e in self.excluded if not is_inside(e, path)} | {path}
        self._index()


def disk_choice(roots: Iterable[str], excluded: Iterable[str] = ()) -> PathChoice:
    """Escolha de itens deste computador, que leva em conta pastas pessoais guardadas em outro disco."""

    def _is_folder_link(path: str) -> bool:
        return os.path.islink(path) and os.path.isdir(path)

    personal = map(str, user_dirs("DOCUMENTS", "DESKTOP", "PICTURES", "VIDEOS", "MUSIC", "DOWNLOAD"))
    return PathChoice(roots, excluded, is_link=_is_folder_link, linked=filter(_is_folder_link, personal))


def linked_folders_left_out(paths: Iterable[str]) -> list[str]:
    """Links para pastas de fora da seleção, logo abaixo das pastas escolhidas: só o link é copiado."""
    roots = list(paths)
    found = []
    for root in roots:
        try:
            with os.scandir(root) as entries:
                links = [entry.path for entry in entries if entry.is_symlink() and entry.is_dir()]
        except OSError:
            continue
        found += [link for link in links if not any(is_inside(os.path.realpath(link), r) for r in roots)]
    return sorted(set(found))


def _parents_of(paths: Iterable[str]) -> set[str]:
    above: set[str] = set()
    for path in paths:
        parent = os.path.dirname(path)
        while parent not in above:
            above.add(parent)
            parent = os.path.dirname(parent)
    return above


def _around(folder: str, path: str, list_children: Callable[[str], Iterable[str]]) -> set[str]:
    """Tudo o que há em ``folder``, menos ``path`` e as pastas que levam a ele."""
    found: set[str] = set()
    while folder != path:
        step = _step_towards(folder, path)
        found |= {child for child in list_children(folder) if child != step}
        folder = step
    return found


def _step_towards(folder: str, path: str) -> str:
    """Próximo item no caminho de ``folder`` até ``path``."""
    base = folder.rstrip("/") + "/"
    return base + path[len(base) :].split("/", 1)[0]


def _unescape_mount(text: str) -> str:
    raw = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), os.fsencode(text))
    return os.fsdecode(raw)


def mounts_inside(
    paths: Iterable[str], excluded: Iterable[str] = (), *, mountinfo: Path = Path("/proc/self/mountinfo")
) -> list[str]:
    """Outros discos montados dentro das pastas escolhidas, sem percorrê-las."""
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="surrogateescape").splitlines()
    except OSError:
        return []
    roots, gone = list(paths), list(excluded)
    found = []
    for line in lines:
        fields = line.split(" ")
        point = _unescape_mount(fields[4]) if len(fields) > 4 else ""
        if (
            point not in roots
            and any(is_inside(point, root) for root in roots)
            and not any(is_inside(point, path) for path in gone)
        ):
            found.append(point)
    return sorted(set(found))


@dataclass
class UsageReport:
    """Tamanho original do que está escolhido; a cópia ocupa menos, por ser comprimida."""

    files: int = 0
    total_bytes: int = 0
    left_out_files: int = 0
    left_out_bytes: int = 0
    unreadable: int = 0
    by_type: dict[str, int] = field(default_factory=dict)
    by_root: dict[str, int] = field(default_factory=dict)
    largest_folders: list[tuple[str, int]] = field(default_factory=list)
    largest_files: list[tuple[str, int]] = field(default_factory=list)
    other_disks: list[str] = field(default_factory=list)


def _is_tagged_cache(folder: str) -> bool:
    try:
        with open(os.path.join(folder, "CACHEDIR.TAG"), "rb") as handle:
            return handle.read(len(_CACHE_TAG)) == _CACHE_TAG
    except OSError:
        return False


def analyze_usage(
    selection: SourceSelection,
    *,
    cancel_event: threading.Event | None = None,
    top: int = 12,
    on_file: Callable[[str, os.stat_result], None] = lambda _path, _info: None,
    any_file_name: bool = False,
) -> UsageReport | None:
    """Percorre o que seria copiado, com as mesmas regras do restic; None se cancelado.

    ``on_file`` recebe cada arquivo que entraria na cópia. Com ``any_file_name``, as regras de nome só
    valem para pastas, e ele recebe também os arquivos que elas deixariam de fora.
    """
    report = UsageReport()
    totals: dict[str, int] = {}
    parents: dict[str, str | None] = {}
    largest: list[tuple[int, str]] = []
    excluded = set(selection.excluded)

    def _count(path: str, info: os.stat_result, folder: str | None) -> None:
        size = info.st_size
        if 0 < selection.max_file_bytes < size:
            report.left_out_files += 1
            report.left_out_bytes += size
            return
        report.files += 1
        report.total_bytes += size
        on_file(path, info)
        kind = _TYPE_BY_EXTENSION.get(os.path.splitext(path)[1][1:].lower(), "other")
        report.by_type[kind] = report.by_type.get(kind, 0) + size
        if folder is not None:
            totals[folder] += size
        heapq.heappush(largest, (size, path))
        if len(largest) > top:
            heapq.heappop(largest)

    roots = [p for p in selection.paths if p not in excluded]
    for root in roots:
        before = report.total_bytes
        if root in parents:
            continue  # já percorrida dentro de outra pasta escolhida
        try:
            root_stat = os.lstat(root)
        except OSError:
            report.unreadable += 1
            continue
        stack: list[str] = []
        if stat.S_ISDIR(root_stat.st_mode):
            stack.append(root)
            parents[root], totals[root] = None, 0
        elif stat.S_ISREG(root_stat.st_mode):
            _count(root, root_stat, None)
        while stack:
            if cancel_event is not None and cancel_event.is_set():
                return None
            folder = stack.pop()
            try:
                with os.scandir(folder) as found:
                    entries = list(found)
            except OSError:
                report.unreadable += 1
                continue
            if selection.skips_caches and any(e.name == "CACHEDIR.TAG" for e in entries) and _is_tagged_cache(folder):
                entries = [entry for entry in entries if entry.name == "CACHEDIR.TAG"]  # o restic guarda só o marcador
            for entry in entries:
                if entry.path in excluded:
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if (is_dir or not any_file_name) and selection.leaves_out(entry.name):
                    if stat.S_ISREG(info.st_mode):
                        report.left_out_files += 1
                        report.left_out_bytes += info.st_size
                elif is_dir:
                    if entry.path not in parents and (selection.cross_mounts or info.st_dev == root_stat.st_dev):
                        parents[entry.path], totals[entry.path] = folder, 0
                        stack.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    _count(entry.path, info, folder)
        report.by_root[root] = report.total_bytes - before

    # Os filhos entram no dicionário depois dos pais: de trás para a frente, cada soma já está completa
    dominant: set[str] = set()
    for folder in reversed(totals):
        parent = parents[folder]
        if parent is not None:
            totals[parent] += totals[folder]
    for folder, parent in parents.items():
        if parent is not None and totals[folder] >= 0.9 * totals[parent]:
            dominant.add(parent)  # quase tudo está numa subpasta: mostrar a subpasta diz mais
    folders = [(p, size) for p, size in totals.items() if size > 0 and parents[p] is not None and p not in dominant]
    report.largest_folders = heapq.nlargest(top, folders, key=lambda item: item[1])
    report.largest_files = [(path, size) for size, path in sorted(largest, reverse=True)]
    if not selection.cross_mounts:
        report.other_disks = mounts_inside(roots, excluded)
    return report


def tree_bytes(folder: str, cancel_event: threading.Event) -> int | None:
    """Tamanho de uma pasta, sem entrar em outros discos; None se cancelado."""
    total = 0
    try:
        device = os.stat(folder).st_dev
        os.scandir(folder).close()
    except OSError:
        return None  # sem acesso, 0 seria mentira
    stack = [folder]
    while stack:
        if cancel_event.is_set():
            return None
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode):
                        total += info.st_size
                    elif stat.S_ISDIR(info.st_mode) and info.st_dev == device:
                        stack.append(entry.path)
        except OSError:
            continue
    return total


def preset_paths(home: Path | None = None) -> dict[str, list[str]]:
    """Conjuntos prontos para marcar de uma vez; só os que existem neste computador."""
    base = home or Path.home()
    presets: dict[str, list[Path]] = {
        name: user_dirs(kind, home=home)
        for name, kind in (
            ("documents", "DOCUMENTS"),
            ("desktop", "DESKTOP"),
            ("pictures", "PICTURES"),
            ("videos", "VIDEOS"),
            ("music", "MUSIC"),
            ("downloads", "DOWNLOAD"),
        )
    }
    presets["keys"] = [base / ".ssh", base / ".gnupg"]
    presets["mail"] = [base / ".thunderbird", base / ".local/share/evolution"]
    presets["browsers"] = [
        base / name
        for name in (".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/vivaldi")
    ]
    presets["programs"] = [base / ".config"]
    found = {name: [str(p) for p in paths if p.is_dir()] for name, paths in presets.items()}
    return {name: paths for name, paths in found.items() if paths}


def recommended_limit_gb(source_bytes: int, usable_bytes: int | None, *, needed_bytes: int = 0) -> int:
    """Limite com folga para versões antigas, sem tomar mais da metade do destino.

    ``needed_bytes`` é o que a próxima cópia precisa para caber sem apagar nada; vale mais que a metade.
    """
    needed = max(needed_bytes, source_bytes * 1.1) / 1024**3
    wanted = max(source_bytes * 1.5 / 1024**3, needed)
    limit = next((step for step in (20, 50, 100, 200, 500, 1000) if step >= wanted), math.ceil(wanted))
    if usable_bytes is not None:
        usable = usable_bytes // 1024**3
        limit = min(limit, max(usable // 2, math.ceil(needed)), max(1, usable))
    return max(1, limit)


def on_battery(base: Path = Path("/sys/class/power_supply")) -> bool:
    """O notebook está usando a bateria? Baterias de mouse e teclado não contam."""

    def _read(folder: Path, name: str) -> str:
        try:
            return (folder / name).read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    supplies = list(base.iterdir()) if base.is_dir() else []
    return any(
        _read(s, "type") == "Battery" and _read(s, "scope") != "Device" and _read(s, "status") == "Discharging"
        for s in supplies
    )
