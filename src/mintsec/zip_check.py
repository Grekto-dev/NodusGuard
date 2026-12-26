"""Reconhece arquivos ZIP com partes que o ClamAV não lê e sobre as quais não avisa."""

from __future__ import annotations

import os
import struct

_LOCAL_HEADER = b"PK\x03\x04"
_CENTRAL_ENTRY = struct.Struct("<4s6xH8xIIHHH8xI")
_END_RECORD = struct.Struct("<4s6xHII")
_ZIP64_LOCATOR = b"PK\x06\x07"
_FULL = 0xFFFFFFFF
_READABLE_METHODS = {0, 6, 8, 9, 12}  # armazenado, implode, deflate, deflate64, bzip2
_MAX_DIRECTORY_BYTES = 16 * 1024**2


def has_unread_members(path: str) -> bool:
    """Há membros em ZIP64 ou com um método de compressão que o ClamAV ignora em silêncio?"""
    try:
        with open(path, "rb") as handle:
            if handle.read(4) != _LOCAL_HEADER:
                return False
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - 66_000))
            tail = handle.read()
            at = tail.rfind(b"PK\x05\x06")
            if at < 0 or len(tail) - at < _END_RECORD.size:
                return False  # sem índice não é um ZIP utilizável; o ClamAV examina os bytes assim mesmo
            if _ZIP64_LOCATOR in tail[max(0, at - 20) : at]:
                return True
            _mark, _count, directory_size, directory_at = _END_RECORD.unpack_from(tail, at)
            if directory_size > _MAX_DIRECTORY_BYTES:
                return True
            handle.seek(directory_at)
            directory = handle.read(directory_size)
            offset = 0
            while offset + 46 <= len(directory):
                mark, method, packed, unpacked, name, extra, comment, local_at = _CENTRAL_ENTRY.unpack_from(
                    directory, offset
                )
                if mark != b"PK\x01\x02":
                    break
                if method not in _READABLE_METHODS or _FULL in (packed, unpacked, local_at):
                    return True
                handle.seek(local_at + 18)
                if _FULL in struct.unpack("<II", handle.read(8).ljust(8, b"\0")):
                    return True
                offset += 46 + name + extra + comment
    except (OSError, struct.error):
        return False
    return False
