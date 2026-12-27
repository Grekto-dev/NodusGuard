"""Reconhece documentos cujo conteúdo virou dados embaralhados, como faz um ransomware."""

from __future__ import annotations

import math
import os
import re
import stat
import zlib
from collections import Counter

_SAMPLE_BYTES = 4096
_MIN_BYTES = 128  # menos que isso não dá para distinguir de texto curto
_BASE64_RE = re.compile(rb"[A-Za-z0-9+/=_\-\s]+")
_VOLUME_RE = re.compile(r"zip$|[a-z]{2}$|[0-9]{2,5}$")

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
    b"!<arch>\n",  # pacotes .deb
    b"wOFF",  # fontes para a web
    b"wOF2",
    b"\0\0\0\x0cjP  ",  # JPEG 2000
    b"\x5d\0\0",  # LZMA
    b"LZIP",
    b"\x1f\x9d",  # compress
    b"\x89LZO",
    b"\x0b\x77",  # AC-3
    b"\x7f\xfe\x80\x01",  # DTS
    b"TTA1",
    b"caff",  # Core Audio
    b"FORM",  # AIFF
    b"\0GITCRYPT\0",  # o git-crypt mantém os nomes dos documentos que tranca
)


def extension(path: str) -> str:
    return os.path.splitext(path)[1][1:].lower()


def is_document(path: str) -> bool:
    """Extensão cujo conteúdo sabemos conferir."""
    return extension(path) in _STARTS


def _is_known(sample: bytes) -> bool:
    """Formato comprimido legítimo.

    MP4, M4A, HEIC e AVIF levam a marca depois do tamanho; tar, depois do nome; MP3 sem etiqueta começa por um quadro.
    """
    if sample.startswith(_KNOWN_STARTS) or sample[4:8] == b"ftyp" or sample[257:262] == b"ustar":
        return True
    return sample[:1] == b"\xff" and sample[1:2] >= b"\xe0"


def _is_text(sample: bytes) -> bool:
    """Texto comum, com ou sem acentos. Dados cifrados só são texto válido quando escritos em base64."""
    if sample.isascii():
        return b" " in sample or b"<" in sample or b"{" in sample
    try:
        sample.decode()
    except UnicodeDecodeError as exc:
        return exc.start >= len(sample) - 3  # a amostra terminou no meio de um caractere
    return True


def _is_incompressible(sample: bytes) -> bool:
    """Nem o código de Huffman encurta: é o caso dos dados cifrados, e custa bem menos do que contar os bytes aqui.

    É mais exigente do que a conta. Só serve para amostras cheias: nas menores, pesa o cabeçalho do formato.
    """
    packer = zlib.compressobj(1, zlib.DEFLATED, -12, 7, zlib.Z_HUFFMAN_ONLY)
    return len(packer.compress(sample)) + len(packer.flush()) > len(sample)


def is_scrambled(sample: bytes) -> bool:
    """Bytes sem padrão nenhum, como os de dados cifrados, inclusive quando escritos em base64."""
    if len(sample) < _MIN_BYTES or _is_known(sample):
        return False
    if _is_text(sample):
        return False  # o caso mais frequente: dispensa a conta
    size = len(sample)
    if size == _SAMPLE_BYTES and _is_incompressible(sample):
        return True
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


def _starts_as_expected(path: str, sample: bytes) -> bool:
    return is_document(path) and sample.startswith(_STARTS[extension(path)] or (b"\0\0",))


def lost_its_format(path: str, sample: bytes) -> bool:
    """O arquivo tem extensão de documento, mas o conteúdo não é mais daquele tipo."""
    return is_document(path) and not _starts_as_expected(path, sample) and is_scrambled(sample)


def _is_next_volume(path: str) -> bool:
    """Um arquivo dividido (``.7z.002``, ``.z02``, ``.tgz.aab``) só traz a marca do formato no primeiro volume."""
    match = _VOLUME_RE.search(path)
    if match is None:
        return False
    base, number = path[: match.start()], match[0]
    if number == "zip":  # é o último volume; os outros são .z01, .z02...
        first = {"z01"}
    elif number.isdigit():
        # O nome dado pela pessoa pode acabar em números, como uma data. E, acabando os números, eles ficam mais
        # compridos: depois do .99 vem o .100
        ends = [(start, size) for start in range(len(number) - 1) for size in range(2, len(number) - start + 1)]
        first = {number[:start] + digit.zfill(size) for start, size in ends for digit in "01"}
        first.add("001.tmp")  # o 7-Zip só dá o nome definitivo ao primeiro volume no fim
    else:
        first = {"aa"}
    return any(_is_known(read_sample(base + name)) for name in first)


def became_scrambled(path: str) -> bool:
    """O arquivo tem conteúdo embaralhado, sem ser de um formato conhecido?"""
    sample = read_sample(path)
    return not _starts_as_expected(path, sample) and is_scrambled(sample) and not _is_next_volume(path)
