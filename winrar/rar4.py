"""RAR4 (RAR 2.9/3.x) container support: header parsing and hashcat mode 12500 ($RAR3$).

RAR4 has two encryption modes:

* ``-hp`` encrypts the whole header chain (file names included). The 8-byte salt and a
  16-byte verification block sit in the last 24 bytes of the file; hashcat mode 12500
  attacks that as ``$RAR3$*0*<salt>*<data>``. This matches openwall's rar2john and the
  public hashcat example hash for 12500.
* ``-p`` encrypts only file data. Each encrypted file header carries an 8-byte salt
  (flag 0x0400); the hash is ``$RAR3$*1*<salt>*<crc>*<pack>*<unp>*1*<data>*<method>``.

RAR4 uses AES-128 with a SHA-1 based KDF, so there is no cheap local check value the way
RAR5 has: verification needs AES. This module therefore only extracts the hashcat hash
(GPU route), mirroring how 7z and WinZip-AES are handled.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Iterator

from .rar5 import ArchiveError

RAR4_SIG = b"Rar!\x1a\x07\x00"

HEAD_MAIN = 0x73
HEAD_FILE = 0x74
HEAD_ENDARC = 0x7b

# archive (main) header flags
MHD_ENCRYPTVER = 0x0080          # file headers are encrypted (-hp) -> hash type 0

# file header flags
LHD_PASSWORD = 0x0004            # file data is encrypted
LHD_SOLID = 0x0010
LHD_LARGE = 0x0100               # 64-bit pack/unp sizes present
LHD_UNICODE = 0x0200
LHD_SALT = 0x0400                # 8-byte per-file salt present
LHD_EXTTIME = 0x1000
LHD_ADDSIZE = 0x8000             # a 4-byte data size (pack size) follows the common header

MODE_RAR3 = "12500"
MAX_PACK_FOR_HASH = 8 << 20

METHOD_NAMES = {0x30: "store", 0x31: "fastest", 0x32: "fast",
                0x33: "normal", 0x34: "good", 0x35: "best"}


@dataclass
class Entry:
    name: str
    size: int
    is_dir: bool = False
    method: int = 0x33
    encrypted: bool = False
    crc32: int | None = None
    mtime: int | None = None
    salt: bytes = b""
    pack_size: int = 0
    data_offset: int = 0

    @property
    def method_name(self) -> str:
        return METHOD_NAMES.get(self.method, "m%02x" % self.method)


def _u16(buf: bytes, pos: int) -> int:
    return struct.unpack_from("<H", buf, pos)[0]


def _u32(buf: bytes, pos: int) -> int:
    return struct.unpack_from("<I", buf, pos)[0]


class Rar4Archive:
    format = "RAR4"

    def __init__(self, path: str):
        self.path = path
        self.entries: list[Entry] = []
        self.headers_encrypted = False
        self.volume = False
        self.comment = ""
        self._size = os.path.getsize(path)
        self._parse()

    # -- parsing ----------------------------------------------------------

    def _parse(self) -> None:
        with open(self.path, "rb") as fh:
            blob = fh.read()
        if not blob.startswith(RAR4_SIG):
            raise ArchiveError("not a RAR4 archive: %s" % self.path)
        pos = len(RAR4_SIG)
        while pos + 7 <= len(blob):
            try:
                htype = blob[pos + 2]
                flags = _u16(blob, pos + 3)
                hsize = _u16(blob, pos + 5)
                if hsize < 7:
                    break
                add = _u32(blob, pos + 7) if flags & LHD_ADDSIZE else 0
            except struct.error:
                break

            if htype == HEAD_MAIN:
                self.volume = bool(flags & 0x0001)
                if flags & MHD_ENCRYPTVER:
                    self.headers_encrypted = True
                    break            # everything past here is encrypted
            elif htype == HEAD_FILE:
                entry = self._parse_file(blob, pos, hsize)
                if entry is not None:
                    self.entries.append(entry)
            elif htype == HEAD_ENDARC:
                break

            pos += hsize + add

    def _parse_file(self, blob: bytes, pos: int, hsize: int) -> Entry | None:
        if pos + 32 > len(blob):
            return None
        flags = _u16(blob, pos + 3)
        pack_low = _u32(blob, pos + 7)
        unp_low = _u32(blob, pos + 11)
        crc = _u32(blob, pos + 16)
        ftime = _u32(blob, pos + 20)
        method = blob[pos + 25]
        name_size = _u16(blob, pos + 26)

        cursor = pos + 32
        pack_size, unp_size = pack_low, unp_low
        if flags & LHD_LARGE:
            if cursor + 8 > len(blob):
                return None
            pack_size |= _u32(blob, cursor) << 32
            unp_size |= _u32(blob, cursor + 4) << 32
            cursor += 8

        name = blob[cursor:cursor + name_size]
        cursor += name_size
        display = name.split(b"\x00", 1)[0] if flags & LHD_UNICODE else name
        name_str = display.decode("utf-8", "replace") if flags & LHD_UNICODE \
            else display.decode("cp437", "replace")

        salt = b""
        if flags & LHD_SALT:
            salt = blob[cursor:cursor + 8]
            cursor += 8

        is_dir = (flags >> 5) & 0x07 == 0x07
        return Entry(
            name=name_str,
            size=unp_size,
            is_dir=is_dir,
            method=method,
            encrypted=bool(flags & LHD_PASSWORD),
            crc32=crc,
            mtime=ftime,
            salt=salt,
            pack_size=pack_size,
            data_offset=cursor,
        )

    # -- queries ----------------------------------------------------------

    @property
    def encrypted_entries(self) -> list[Entry]:
        return [e for e in self.entries if e.encrypted and not e.is_dir]

    @property
    def total_size(self) -> int:
        return sum(e.size for e in self.entries if not e.is_dir)

    def __len__(self) -> int:
        return len([e for e in self.entries if not e.is_dir])

    def __iter__(self) -> Iterator[Entry]:
        return iter(self.entries)

    def smallest_target(self) -> Entry | None:
        pool = [e for e in self.encrypted_entries if e.salt]
        return min(pool, key=lambda e: (e.size, e.name)) if pool else None

    def unique_targets(self) -> list[Entry]:
        target = self.smallest_target()
        return [target] if target else []

    def _header_hash(self) -> str | None:
        """Type 0 (-hp): salt + verifier live in the last 24 bytes of the file."""
        if self._size < len(RAR4_SIG) + 24:
            return None
        with open(self.path, "rb") as fh:
            fh.seek(self._size - 24)
            tail = fh.read(24)
        if len(tail) != 24:
            return None
        return "$RAR3$*0*%s*%s" % (tail[:8].hex(), tail[8:24].hex())

    def _file_hash(self, entry: Entry) -> str | None:
        """Type 1 (-p): per-file salt, crc, sizes and the encrypted payload."""
        if not entry.salt or entry.pack_size <= 0:
            return None
        if entry.pack_size > MAX_PACK_FOR_HASH:
            raise ArchiveError("encrypted stream is over the %d MiB hashcat buffer"
                               % (MAX_PACK_FOR_HASH >> 20))
        with open(self.path, "rb") as fh:
            fh.seek(entry.data_offset)
            data = fh.read(entry.pack_size)
        if len(data) < entry.pack_size:
            return None
        return "$RAR3$*1*%s*%08x*%d*%d*1*%s*%02x" % (
            entry.salt.hex(),
            entry.crc32 or 0,
            entry.pack_size,
            entry.size,
            data.hex(),
            entry.method,
        )

    def hashes(self) -> list[str]:
        if self.headers_encrypted:
            line = self._header_hash()
            if not line:
                raise ArchiveError("RAR4 headers are encrypted but the salt block is missing")
            return [line]
        lines = []
        for entry in self.unique_targets():
            line = self._file_hash(entry)
            if line:
                lines.append(line)
        return lines
