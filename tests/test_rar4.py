"""RAR4 (mode 12500 / $RAR3$) parser tests.

RAR 7.x can no longer create RAR4 archives, so the fixtures are built by hand from the
documented block layout. The type-0 case reproduces the public hashcat example hash for
mode 12500 (password "hashcat"), which pins both the extraction and the output format.
"""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from winrar import formats, rar4  # noqa: E402

MARK = b"Rar!\x1a\x07\x00"

# the canonical hashcat -m 12500 example hash (password: "hashcat")
HASHCAT_EXAMPLE = "$RAR3$*0*45109af8ab5f297a*adbf6c5385d7a40373e8f77d7b89d317"


def _main_block(flags: int) -> bytes:
    body = struct.pack("<HI", 0, 0)                 # HighPosAV + PosAV
    hsize = 7 + len(body)
    return b"\x00\x00" + bytes([0x73]) + struct.pack("<HH", flags, hsize) + body


def _end_block() -> bytes:
    return b"\x00\x00" + bytes([0x7b]) + struct.pack("<HH", 0, 7)


def _file_block(name: bytes, data: bytes, salt: bytes, crc: int,
                unp: int, method: int = 0x33) -> bytes:
    flags = 0x8000 | 0x0004 | 0x0400                # addsize + encrypted + salt
    hsize = 32 + len(name) + 8
    return (b"\x00\x00" + bytes([0x74]) + struct.pack("<HH", flags, hsize)
            + struct.pack("<I", len(data))          # pack size (addsize)
            + struct.pack("<I", unp)                # unpacked size
            + bytes([2])                            # host os
            + struct.pack("<I", crc)                # file crc
            + struct.pack("<I", 0)                  # ftime
            + bytes([29, method])                   # unpack version, method
            + struct.pack("<H", len(name))          # name size
            + struct.pack("<I", 0x20)               # attributes
            + name + salt + data)


def _write(blob: bytes) -> str:
    fh = tempfile.NamedTemporaryFile(suffix=".rar", delete=False)
    fh.write(blob)
    fh.close()
    return fh.name


class TestRar4Headers(unittest.TestCase):
    def setUp(self):
        salt = bytes.fromhex("45109af8ab5f297a")
        data = bytes.fromhex("adbf6c5385d7a40373e8f77d7b89d317")
        self.path = _write(MARK + _main_block(0x0080) + salt + data)

    def tearDown(self):
        os.unlink(self.path)

    def test_detected_as_rar4(self):
        self.assertEqual(formats.sniff(self.path), "RAR4")
        archive = formats.open_archive(self.path)
        self.assertIsInstance(archive, rar4.Rar4Archive)
        self.assertTrue(archive.headers_encrypted)

    def test_matches_hashcat_example(self):
        archive = formats.open_archive(self.path)
        self.assertEqual(archive.hashes(), [HASHCAT_EXAMPLE])

    def test_target_is_gpu_only(self):
        target = formats.pick_target(formats.open_archive(self.path))
        self.assertEqual(target.kind, "rar3")
        self.assertEqual(target.mode, "12500")
        self.assertFalse(target.supports_cpu())


class TestRar4FileData(unittest.TestCase):
    def setUp(self):
        self.salt = bytes.fromhex("1122334455667788")
        self.data = bytes(range(16))
        blob = (MARK + _main_block(0x0000)
                + _file_block(b"a.txt", self.data, self.salt, crc=0x12345678, unp=11)
                + _end_block())
        self.path = _write(blob)

    def tearDown(self):
        os.unlink(self.path)

    def test_entry_parsed(self):
        archive = formats.open_archive(self.path)
        self.assertFalse(archive.headers_encrypted)
        entry = list(archive)[0]
        self.assertEqual(entry.name, "a.txt")
        self.assertEqual(entry.size, 11)
        self.assertEqual(entry.method_name, "normal")
        self.assertTrue(entry.encrypted)

    def test_hash_line(self):
        archive = formats.open_archive(self.path)
        expected = "$RAR3$*1*1122334455667788*12345678*16*11*1*%s*33" % self.data.hex()
        self.assertEqual(archive.hashes(), [expected])

    def test_mode_and_crypto_label(self):
        archive = formats.open_archive(self.path)
        self.assertEqual(formats.mode_for(archive), "12500")
        self.assertIn("RAR3", formats.crypto_label(archive))


if __name__ == "__main__":
    unittest.main()
