"""Tests for the bypass layer: python -m unittest discover -s tests -v"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from winrar import bypass  # noqa: E402

ZIPCRYPTO = os.path.join(ROOT, "examples", "sample_zipcrypto.zip")
RAR5 = os.path.join(ROOT, "examples", "sample.rar")
ZIP_AES = os.path.join(ROOT, "examples", "sample_aes.zip")


class TestExplain(unittest.TestCase):
    def test_zipcrypto_is_attackable(self):
        lines = " ".join(bypass.explain(ZIPCRYPTO))
        self.assertIn("ZipCrypto", lines)
        self.assertIn("known-plaintext", lines)

    def test_rar5_is_not(self):
        lines = " ".join(bypass.explain(RAR5))
        self.assertIn("RAR5", lines)
        self.assertIn("no known attack", lines)

    def test_aes_zip_is_not(self):
        lines = " ".join(bypass.explain(ZIP_AES))
        self.assertIn("no known attack", lines)


class TestCandidates(unittest.TestCase):
    def test_zipcrypto_entries(self):
        from winrar import ziparchive

        archive = ziparchive.ZipArchive(ZIPCRYPTO)
        names = bypass.zipcrypto_candidates(archive)
        self.assertEqual(sorted(names), ["hello.txt", "note.txt"])


class TestErrors(unittest.TestCase):
    def test_missing_bkcrack(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain = os.path.join(tmp, "known.bin")
            with open(plain, "wb") as fh:
                fh.write(b"x" * 32)
            with self.assertRaises(bypass.BypassError):
                bypass.known_plaintext_attack(ZIPCRYPTO, "hello.txt", plain,
                                              bkcrack=os.path.join(tmp, "nope.exe"))

    def test_short_plaintext_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain = os.path.join(tmp, "short.bin")
            with open(plain, "wb") as fh:
                fh.write(b"abc")
            exe = bypass.find_bkcrack()
            if not exe:
                self.skipTest("bkcrack not installed")
            with self.assertRaises(bypass.BypassError):
                bypass.known_plaintext_attack(ZIPCRYPTO, "hello.txt", plain, bkcrack=exe)


if __name__ == "__main__":
    unittest.main()
