from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pe_elf_inspect.cli import main  # noqa: E402
from pe_elf_inspect.inspector import inspect_binary  # noqa: E402


def _build_synthetic_pe64(rwx: bool = True, high_entropy: bool = True, overlay: bytes = b"") -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,  # AMD64
        2,  # 2 sections
        1766000000,  # valid timestamp
        0,
        0,
        0xF0,  # SizeOfOptionalHeader (PE32+)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt, 16, 0x2000 if rwx else 0x1000)  # EntryPoint

    sec1_flags = 0x60000020  # R-X .text
    sec2_flags = 0xE0000020 if rwx else 0x40000040  # RWX UPX1 vs R-- .rdata

    raw1_off = 0x200
    raw1_data = (
        b"VirtualAllocEx\x00WriteProcessMemory\x00IsDebuggerPresent\x00"
        b"https://stage-beacon.example.invalid/check\x00"
    ).ljust(0x200, b"\x90")

    raw2_off = 0x400
    if high_entropy:
        raw2_data = bytes((i * 73 + 19) % 256 for i in range(1024))
    else:
        raw2_data = b"A" * 512

    sec1 = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x200, 0x1000, len(raw1_data), raw1_off, 0, 0, 0, 0, sec1_flags)
    sec2 = struct.pack("<8sIIIIIIHHI", b"UPX1\x00\x00\x00\x00", len(raw2_data), 0x2000, len(raw2_data), raw2_off, 0, 0, 0, 0, sec2_flags)

    header = bytes(dos) + pe_sig + coff + bytes(opt) + sec1 + sec2
    padded = header.ljust(raw1_off, b"\x00") + raw1_data
    padded = padded.ljust(raw2_off, b"\x00") + raw2_data + overlay
    return padded


def _build_synthetic_elf64() -> bytes:
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # ELF64, little-endian
    phoff = 64
    phentsize = 56
    phnum = 2

    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"
    interp_off = phoff + phnum * phentsize
    payload_off = interp_off + len(interp_bytes)
    payload = b"memfd_create\x00ptrace\x00198.51.100.42\x00/proc/self/mem\x00"

    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # ET_DYN
        0x3E,  # x86_64
        1,
        0x401000,
        phoff,
        0,  # stripped section table (shnum=0)
        0,
        64,
        phentsize,
        phnum,
        64,
        0,
        0,
    )
    ph_rwx = struct.pack("<IIQQQQQQ", 1, 0x7, 0, 0x400000, 0x400000, 0x200, 0x200, 0x1000)  # PT_LOAD RWX
    ph_interp = struct.pack(
        "<IIQQQQQQ", 3, 0x4, interp_off, 0x400100, 0x400100, len(interp_bytes), len(interp_bytes), 1
    )
    blob = ehdr + ph_rwx + ph_interp + interp_bytes + payload
    assert len(ehdr) == 64 and interp_off == payload_off - len(interp_bytes)
    return blob


class TestPeElfInspect(unittest.TestCase):
    def test_pe64_anomalies_and_capabilities(self) -> None:
        pe = _build_synthetic_pe64(rwx=True, high_entropy=True, overlay=b"Z" * 300)
        report = inspect_binary(pe)

        self.assertEqual(report.format, "PE32+")
        self.assertEqual(report.bitness, 64)
        self.assertIn("x86_64", report.architecture)
        self.assertTrue(any("rwx_section" in a for a in report.anomalies))
        self.assertTrue(any("high_entropy_section" in a for a in report.anomalies))
        self.assertTrue(any("packer_section_name" in a for a in report.anomalies))
        self.assertTrue(any("appended_overlay" in a for a in report.anomalies))
        self.assertIn("process_injection", report.capabilities)
        self.assertIn("anti_debug_vm", report.capabilities)
        self.assertIn("https://stage-beacon.example.invalid/check", report.urls)

    def test_elf64_rwx_and_stripped_sections(self) -> None:
        elf = _build_synthetic_elf64()
        report = inspect_binary(elf)

        self.assertIn("ELF64", report.format)
        self.assertEqual(report.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertIn("stripped_section_header_table", report.anomalies)
        self.assertTrue(any("rwx_pt_load_segment" in a for a in report.anomalies))
        self.assertIn("in_memory_execution", report.capabilities)
        self.assertIn("anti_debug_vm", report.capabilities)
        self.assertIn("198.51.100.42", report.ipv4_addresses)

    def test_malformed_inputs_rejected_cleanly(self) -> None:
        with self.assertRaises(ValueError):
            inspect_binary(b"NOT_A_BINARY")
        with self.assertRaises(ValueError):
            inspect_binary(b"MZ" + b"\x00" * 10)
        with self.assertRaises(ValueError):
            inspect_binary(b"\x7fELF\x02")

    def test_cli_execution(self) -> None:
        pe = _build_synthetic_pe64()
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tmp:
            tmp.write(pe)
            tmp_path = Path(tmp.name)
        try:
            out = StringIO()
            with patch("sys.stdout", out):
                rc = main([str(tmp_path), "--format", "json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed["format"], "PE32+")
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
