"""Reconhece documentos cujo conteúdo virou dados embaralhados, como faz um ransomware."""

from __future__ import annotations

import math
import os
import re
import stat
from collections import Counter

_SAMPLE_BYTES = 4096
_MIN_BYTES = 128  # menos que isso não dá para distinguir de texto curto
_BASE64_RE = re.compile(rb"[A-Za-z0-9+/=_\-\s]+")

_ZIP = b"PK"
_OLE = b"\xd0\xcf\x11\xe0"  # Office antigo e documentos modernos protegidos por senha
# Extensão -> como o arquivo pode começar. Vazio: texto, que não tem marca própria
_STARTS: dict[str, tuple[bytes, ...]] = {
    **dict.fromkeys(("jpg", "jpeg"), (b"\xff\xd8",)),
    "png": (b"\x89PNG",),
    "gif": (b"GIF8",),
    "webp": (b"RIFF",),
    "psd": (b"8BPS",),
    **dict.fromkeys(("tif", "tiff"), (b"II", b"MM")),
    "pdf": (b"%PDF",),
    **dict.fromkeys(("docx", "xlsx", "pptx", "docm", "xlsm"), (_ZIP, _OLE)),
    **dict.fromkeys(("odt", "ods", "odp", "epub", "zip"), (_ZIP,)),
    **dict.fromkeys(("doc", "xls", "ppt"), (_OLE,)),
    "rtf": (b"{\\rtf",),
    "sqlite": (b"SQLite",),
    "7z": (b"7z\xbc\xaf",),
    "rar": (b"Rar!",),
    "flac": (b"fLaC", b"ID3"),
    "blend": (b"BLENDER", b"\x28\xb5\x2f\xfd", b"\x1f\x8b"),
    **dict.fromkeys(
        ("txt", "md", "csv", "json", "xml", "html", "htm", "css", "js", "py", "c", "h", "cpp", "java", "rs", "go")
        + ("sh", "sql", "tex", "ini", "yaml", "yml", "svg", "srt", "log"),
        (),
    ),
}
# Formatos comprimidos legítimos que parecem aleatórios e podem aparecer com qualquer extensão
_KNOWN_STARTS = tuple({start for starts in _STARTS.values() for start in starts if len(start) > 1}) + (
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ",
    b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18",
    b"OggS",
    b"RIFF",
    b"ID3",
    b"\x1aE\xdf\xa3",
    b"\x7fELF",
    b"\x78\x01",
    b"\x78\x9c",
    b"\x78\xda",
    b"\xff\x0a",  # JPEG XL
    b"\0\0\0\x0cJXL ",
    b"\x30\x26\xb2\x75",  # WMA e WMV
    b"wvpk",
    b"MAC ",
    b"MPCK",
)


def extension(path: str) -> str:
    return os.path.splitext(path)[1][1:].lower()


def is_document(path: str) -> bool:
    """Extensão cujo conteúdo sabemos conferir."""
    return extension(path) in _STARTS


def _is_media(sample: bytes) -> bool:
    """MP4, M4A, HEIC e AVIF levam a marca depois do tamanho; MP3 sem etiqueta começa por um quadro."""
    return sample[4:8] == b"ftyp" or (sample[0] == 0xFF and sample[1] & 0xE0 == 0xE0)


def is_scrambled(sample: bytes) -> bool:
    """Bytes sem padrão nenhum, como os de dados cifrados, inclusive quando escritos em base64."""
    if len(sample) < _MIN_BYTES or sample.startswith(_KNOWN_STARTS) or _is_media(sample):
        return False
    if sample.isascii() and (b" " in sample or b"<" in sample or b"{" in sample):
        return False  # texto comum, o caso mais frequente: dispensa a conta
    size = len(sample)
    entropy = -sum(count / size * math.log2(count / size) for count in Counter(sample).values())
    if entropy > 8 - 255 / (2 * size * math.log(2)) - 0.25:  # o que se espera de bytes aleatórios, com folga
        return True
    return entropy > 5.6 and _BASE64_RE.fullmatch(sample) is not None and b" " not in sample


def read_sample(path: str) -> bytes:
    """Início do arquivo; vazio se não for um arquivo comum ou não puder ser lido."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return b""
    try:
        return os.read(handle, _SAMPLE_BYTES) if stat.S_ISREG(os.fstat(handle).st_mode) else b""
    except OSError:
        return b""
    finally:
        os.close(handle)


def lost_its_format(path: str, sample: bytes) -> bool:
    """O arquivo tem extensão de documento, mas o conteúdo não é mais daquele tipo."""
    return is_document(path) and not sample.startswith(_STARTS[extension(path)] or (b"\0\0",)) and is_scrambled(sample)


def became_scrambled(path: str) -> bool:
    """O arquivo tem conteúdo embaralhado, sem ser de um formato conhecido?"""
    sample = read_sample(path)
    return is_scrambled(sample) and (not is_document(path) or lost_its_format(path, sample))
