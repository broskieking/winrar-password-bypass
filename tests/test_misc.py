"""Unit tests for the smaller fixes: coder decode, wordlist BOMs, resume, gpu parsing, UI."""

from __future__ import annotations

import io
import lzma
import os
import sys
import tempfile
import unittest
import zlib
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from winrar import attacks, engine, gpu, sevenzip, ui  # noqa: E402


class TestSevenZipCoders(unittest.TestCase):
    def setUp(self):
        self.payload = b"\x01" + b"7z-header-ish-bytes " * 32

    def _roundtrip(self, coder, blob):
        return sevenzip._decode_coder(coder, blob, len(self.payload))

    def test_copy(self):
        coder = sevenzip.Coder(codec_id=sevenzip.COPY_ID)
        self.assertEqual(self._roundtrip(coder, self.payload), self.payload)

    def test_deflate(self):
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        blob = comp.compress(self.payload) + comp.flush()
        coder = sevenzip.Coder(codec_id=sevenzip.DEFLATE_ID)
        self.assertEqual(self._roundtrip(coder, blob), self.payload)

    def test_lzma2(self):
        filt = [{"id": lzma.FILTER_LZMA2, "dict_size": sevenzip._lzma2_dict_size(18)}]
        blob = lzma.compress(self.payload, format=lzma.FORMAT_RAW, filters=filt)
        coder = sevenzip.Coder(codec_id=sevenzip.LZMA2_ID, properties=bytes([18]))
        self.assertEqual(self._roundtrip(coder, blob), self.payload)

    def test_lzma1(self):
        filt = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2}]
        blob = lzma.compress(self.payload, format=lzma.FORMAT_RAW, filters=filt)
        props = bytes([(2 * 5 + 0) * 9 + 3]) + (1 << 24).to_bytes(4, "little")
        coder = sevenzip.Coder(codec_id=sevenzip.LZMA1_ID, properties=props)
        self.assertEqual(self._roundtrip(coder, blob), self.payload)

    def test_unsupported_coder_raises(self):
        coder = sevenzip.Coder(codec_id=b"\xff\xff")
        with self.assertRaises(sevenzip.ArchiveError):
            self._roundtrip(coder, self.payload)


class TestWordlistBom(unittest.TestCase):
    def _words(self, raw: bytes) -> list[str]:
        fh = tempfile.NamedTemporaryFile(suffix=".txt", delete=False)
        fh.write(raw)
        fh.close()
        try:
            return list(attacks.read_wordlist(fh.name))
        finally:
            os.unlink(fh.name)

    def test_utf8_bom_stripped(self):
        words = self._words("﻿password\nsecret\n".encode("utf-8"))
        self.assertEqual(words, ["password", "secret"])

    def test_utf16_bom(self):
        words = self._words("hello\nworld\n".encode("utf-16"))
        self.assertEqual(words, ["hello", "world"])

    def test_plain_utf8(self):
        words = self._words(b"abc\ndef\n")
        self.assertEqual(words, ["abc", "def"])


class TestResume(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            engine.save_resume(path, 500, "stage-a")
            self.assertEqual(engine.load_resume(path, "stage-a"), 500)

    def test_stage_mismatch_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            engine.save_resume(path, 500, "stage-a")
            self.assertEqual(engine.load_resume(path, "stage-b"), 0)

    def test_missing_file(self):
        self.assertEqual(engine.load_resume(None, "x"), 0)
        self.assertEqual(engine.load_resume("/no/such/file.json", "x"), 0)


class TestGpuParsing(unittest.TestCase):
    def test_parse_speed_scales(self):
        self.assertEqual(gpu._parse_speed("12.5", "k"), 12500.0)
        self.assertEqual(gpu._parse_speed("2", "M"), 2_000_000.0)
        self.assertEqual(gpu._parse_speed("3", ""), 3.0)
        self.assertEqual(gpu._parse_speed("bad", "k"), 0.0)

    def test_read_potfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "potfile")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("$rar5$16$aa:hunter2\n")
                fh.write("$rar5$16$bb:pass:with:colons\n")
            pot = gpu.read_potfile(path)
            self.assertEqual(pot["$rar5$16$aa"], "hunter2")
            self.assertEqual(pot["$rar5$16$bb"], "pass:with:colons")


class TestProgressNonTty(unittest.TestCase):
    def test_forced_update_prints(self):
        """Regression: the non-TTY branch used to never print (last_draw == now)."""
        buf = io.StringIO()
        progress = ui.Progress(total=1000, label="test", stream=buf)
        with redirect_stdout(buf):
            progress.update(500, force=True)
        self.assertIn("test", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
