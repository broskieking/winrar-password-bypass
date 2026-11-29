"""Bypass attempts that do not guess passwords.

What actually exists, per format:

* **ZipCrypto** (legacy ZIP): a known-plaintext attack. With 12+ bytes of a file that
  is inside the archive and its offset, the internal keys are recovered and the archive
  is rewritten without encryption. The password is never needed. Implemented here on
  top of bkcrack.
* **RAR3/RAR4 with encrypted headers**: no key recovery, but the header check makes
  verification cheap; hashcat mode 12500 attacks that. Not implemented (needs rar2john).
* **RAR5, 7z, WinZip AES**: no known attack. The only non-guessing route is finding the
  password where it was delivered, which is what pass-hunt does.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

from . import formats, ziparchive

MIN_PLAINTEXT = 12


class BypassError(Exception):
    pass


@dataclass
class BypassResult:
    ok: bool
    message: str
    output: str | None = None
    keys: str | None = None


def find_bkcrack(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if os.path.isfile(explicit) else shutil.which(explicit)
    for name in ("bkcrack", "bkcrack.exe"):
        found = shutil.which(name)
        if found:
            return found
    for root in (os.environ.get("USERPROFILE", ""), os.environ.get("LOCALAPPDATA", ""),
                 os.getcwd()):
        for base, dirs, files in os.walk(root):
            depth = base[len(root):].count(os.sep)
            if depth > 3:
                dirs[:] = []
                continue
            if "bkcrack.exe" in files:
                return os.path.join(base, "bkcrack.exe")
    return None


def _run(command: list[str], timeout: int = 600) -> tuple[int, str]:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                              errors="replace")
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def _parse_keys(output: str) -> str | None:
    match = re.search(r"Keys:\s*([0-9a-fA-F]{8}\s+[0-9a-fA-F]{8}\s+[0-9a-fA-F]{8})", output)
    return match.group(1) if match else None


def zipcrypto_candidates(archive: ziparchive.ZipArchive) -> list[str]:
    return [entry.name for entry in archive.encrypted_entries if not entry.aes]


def known_plaintext_attack(
    archive_path: str,
    entry_name: str,
    plaintext_path: str,
    offset: int = 0,
    bkcrack: str | None = None,
    output: str | None = None,
    min_bytes: int = MIN_PLAINTEXT,
) -> BypassResult:
    exe = find_bkcrack(bkcrack)
    if not exe:
        raise BypassError("bkcrack not found: download it from github.com/kimci86/bkcrack "
                          "and pass --bkcrack PATH")

    with open(plaintext_path, "rb") as fh:
        plaintext = fh.read()
    if len(plaintext) < min_bytes:
        raise BypassError("known plaintext must be at least %d bytes, got %d"
                          % (min_bytes, len(plaintext)))

    with tempfile.TemporaryDirectory(prefix="bypass-") as tmp:
        proof = os.path.join(tmp, "known.bin")
        with open(proof, "wb") as fh:
            fh.write(plaintext)

        code, out = _run([exe, "-C", archive_path, "-c", entry_name,
                          "-p", proof, "-o", str(offset)])
        keys = _parse_keys(out)
        if not keys:
            return BypassResult(False, "no keys recovered at offset %d" % offset, out)

        target = output or os.path.splitext(archive_path)[0] + ".decrypted.zip"
        code, out2 = _run([exe, "-C", archive_path, "-k", *keys.split(),
                           "-D", target])
        if not os.path.exists(target):
            return BypassResult(False, "keys recovered but decryption failed", None, keys)
        return BypassResult(True, "archive decrypted without the password", target, keys)


def scan_offsets(archive_path: str, entry_name: str, plaintext_path: str,
                 maximum: int = 4096, bkcrack: str | None = None) -> BypassResult:
    """Try the plaintext at increasing offsets, since the usual unknown is where it sits."""
    exe = find_bkcrack(bkcrack)
    if not exe:
        raise BypassError("bkcrack not found")
    with open(plaintext_path, "rb") as fh:
        plaintext = fh.read()
    with tempfile.TemporaryDirectory(prefix="bypass-") as tmp:
        proof = os.path.join(tmp, "known.bin")
        with open(proof, "wb") as fh:
            fh.write(plaintext)
        for offset in range(0, maximum + 1, 1):
            code, out = _run([exe, "-C", archive_path, "-c", entry_name,
                              "-p", proof, "-o", str(offset)], timeout=600)
            keys = _parse_keys(out)
            if keys:
                return BypassResult(True, "keys recovered at offset %d" % offset, None, keys)
    return BypassResult(False, "no offset in 0..%d worked" % maximum, None, None)


def explain(path: str) -> list[str]:
    """What can be done for this container, in plain sentences."""
    kind = formats.sniff(path)
    lines: list[str] = []
    if kind == "ZIP":
        archive = ziparchive.ZipArchive(path)
        crypto = archive.declared_crypto()
        if crypto == "none":
            lines.append("archive is not encrypted")
        elif "ZipCrypto" in crypto:
            lines.append("ZipCrypto: known-plaintext attack is possible.")
            lines.append("  12+ bytes of any file inside the archive, and its offset, "
                         "recover the keys.")
            lines.append("  bkcrack rewrites the archive; the password is never needed.")
            if known := zipcrypto_candidates(archive):
                lines.append("  encrypted entries: " + ", ".join(known[:6]))
        else:
            lines.append("%s: no known attack. AES entries need the password." % crypto)
    elif kind == "RAR5":
        lines.append("RAR5: no known attack on AES-256 + PBKDF2.")
        lines.append("  The password check makes verification cheap, nothing more.")
        lines.append("  Real routes: find the password where it was delivered (pass-hunt),")
        lines.append("  or obtain the same content from a source that is not encrypted.")
    elif kind == "7Z":
        lines.append("7zAES: no known attack.")
    else:
        lines.append("unknown container: %s" % kind)
    return lines
