"""Cache local de arquivos já verificados, usado pela verificação rápida incremental.

O cache só serve para *pular* trabalho, então toda dúvida resulta em nova leitura:

- um arquivo é considerado inalterado apenas se inode, tamanho, mtime e ctime coincidem
  (o ctime é mantido pelo kernel e não pode ser ajustado com utime());
- só entram no cache arquivos que o ClamAV confirmou como limpos e que não mudaram
  durante a leitura;
- sistemas de arquivos sem ctime confiável (FAT, NTFS via FUSE, rede) nunca usam o cache;
- com assinaturas novas, arquivos recentes são relidos sempre e os demais em rodízio,
  no máximo a cada REVERIFY_MAX_DAYS dias.

O arquivo pertence ao próprio usuário: um processo já executando com a conta dele poderia
alterá-lo. A verificação completa ignora o cache e continua lendo tudo.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from mintsec.contracts import ensure_private_dir

_DAY = 86_400.0

# Arquivos alterados há menos tempo que isto são relidos a cada nova base de assinaturas.
RECENT_FILE_DAYS = 3.0
# Os demais são relidos em rodízio, com prazo fixo por arquivo dentro deste intervalo.
REVERIFY_MIN_DAYS = 3.0
REVERIFY_MAX_DAYS = 6.0
# Entradas mais antigas que isto são de arquivos removidos (os vivos já teriam sido relidos).
PURGE_AFTER_DAYS = 30.0
# Um arquivo alterado há menos tempo que isto pode mudar de novo sem alterar o ctime
# (escritas por mmap só atualizam o ctime quando o kernel grava a página, dezenas de segundos depois).
RACY_WINDOW_SECONDS = 60.0

_TRUSTED_CTIME_FS = frozenset(
    {"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "bcachefs", "tmpfs", "overlay", "ecryptfs"}
)
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


@dataclass(frozen=True, slots=True)
class FileSignature:
    """Metadados que identificam uma versão específica de um arquivo."""

    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def from_stat(cls, st: os.stat_result) -> FileSignature:
        # SQLite guarda inteiros de 63 bits com sinal; alguns sistemas usam inodes maiores
        return cls(st.st_ino & 0x7FFF_FFFF_FFFF_FFFF, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def reverify_period_seconds(path: str) -> float:
    """Prazo de releitura do arquivo: fixo por caminho, para diluir o custo entre os dias."""
    spread = (REVERIFY_MAX_DAYS - REVERIFY_MIN_DAYS) * _DAY
    fraction = zlib.crc32(os.fsencode(path)) / 0xFFFFFFFF
    return REVERIFY_MIN_DAYS * _DAY + fraction * spread


class TrustedFilesystems:
    """Informa se o ctime do sistema de arquivos de um diretório é confiável."""

    def __init__(self, mountinfo_path: Path = Path("/proc/self/mountinfo")) -> None:
        self._mounts: list[tuple[str, str]] = []
        self._by_dev: dict[int, bool] = {}
        try:
            raw = mountinfo_path.read_text(encoding="utf-8", errors="surrogateescape")
        except OSError:
            return
        for line in raw.splitlines():
            left, sep, right = line.partition(" - ")
            fields = left.split(" ")
            if not sep or len(fields) < 5 or not right:
                continue
            mount_point = _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), fields[4])
            self._mounts.append((mount_point, right.split(" ", 1)[0]))

    def is_trusted(self, st_dev: int, directory: str) -> bool:
        cached = self._by_dev.get(st_dev)
        if cached is None:
            cached = self._fs_type(os.path.realpath(directory)) in _TRUSTED_CTIME_FS
            self._by_dev[st_dev] = cached
        return cached

    def _fs_type(self, real_dir: str) -> str:
        best_len, best_type = -1, ""
        for mount_point, fs_type in self._mounts:
            prefix = mount_point.rstrip("/") + "/"
            # ">=": entre montagens no mesmo ponto vale a última, que encobre as anteriores
            if (real_dir + "/").startswith(prefix) and len(prefix) >= best_len:
                best_len, best_type = len(prefix), fs_type
        return best_type


class ScanCache:
    """Persistência SQLite dos arquivos limpos conhecidos."""

    def __init__(self, path: Path, *, profile: str) -> None:
        if path.is_symlink():
            raise PermissionError(f"Cache de verificação não pode ser symlink: {path}")
        ensure_private_dir(path.parent, 0o700)
        self.path = path
        self._lock = threading.Lock()
        try:
            self._conn = self._open(profile)
        except sqlite3.OperationalError:
            raise  # bloqueado ou sem espaço: o arquivo pode estar íntegro
        except sqlite3.DatabaseError:
            # Arquivo corrompido: descarta e recomeça (o custo é apenas reler tudo uma vez)
            for suffix in ("", "-journal"):
                Path(f"{path}{suffix}").unlink(missing_ok=True)
            self._conn = self._open(profile)

    def _open(self, profile: str) -> sqlite3.Connection:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        os.close(fd)
        os.chmod(self.path, 0o600)
        conn = sqlite3.connect(str(self.path), timeout=5.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clean_files (
                    path BLOB PRIMARY KEY,
                    ino INTEGER NOT NULL,
                    size INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    ctime_ns INTEGER NOT NULL,
                    db_tag TEXT NOT NULL,
                    scanned_at REAL NOT NULL
                ) WITHOUT ROWID
                """
            )
            row = conn.execute("SELECT value FROM meta WHERE key = 'profile'").fetchone()
            if row is None or row[0] != profile:
                # Outro motor ou outros limites: resultados antigos não valem mais
                conn.execute("DELETE FROM clean_files")
                conn.execute("INSERT OR REPLACE INTO meta VALUES ('profile', ?)", (profile,))
            conn.commit()
        except BaseException:
            conn.close()
            raise
        return conn

    def needs_scan(self, path: str, sig: FileSignature, *, db_tag: str, now: float) -> bool:
        """Decide se o arquivo precisa ser lido pelo ClamAV nesta verificação."""
        with self._lock:
            row = self._conn.execute(
                "SELECT ino, size, mtime_ns, ctime_ns, db_tag, scanned_at FROM clean_files WHERE path = ?",
                (os.fsencode(path),),
            ).fetchone()
        if row is None or FileSignature(*row[:4]) != sig:
            return True
        age = now - float(row[5])
        file_age = now - sig.ctime_ns / 1e9
        if age < 0 or file_age < 0:
            return True  # relógio alterado: as idades não são confiáveis
        if row[4] == db_tag:
            return False
        return file_age < RECENT_FILE_DAYS * _DAY or age >= reverify_period_seconds(path)

    def store_clean(
        self, entries: Iterable[tuple[str, FileSignature]], *, db_tag: str, scanned_at: float
    ) -> None:
        """Guarda de uma vez os arquivos confirmados como limpos por uma execução confiável."""
        rows = [
            (os.fsencode(path), sig.ino, sig.size, sig.mtime_ns, sig.ctime_ns, db_tag, scanned_at)
            for path, sig in entries
        ]
        with self._lock, self._conn:
            self._conn.executemany("INSERT OR REPLACE INTO clean_files VALUES (?, ?, ?, ?, ?, ?, ?)", rows)

    def purge_old(self, *, now: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM clean_files WHERE scanned_at < ?", (now - PURGE_AFTER_DAYS * _DAY,)
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
