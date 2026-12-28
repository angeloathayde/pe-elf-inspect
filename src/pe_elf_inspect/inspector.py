from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Tuple

MAX_BINARY_BYTES = 64 * 1024 * 1024

PE_MACHINES = {
    0x014C: "x86 (IMAGE_FILE_MACHINE_I386)",
    0x8664: "x86_64 (IMAGE_FILE_MACHINE_AMD64)",
    0xAA64: "ARM64 (IMAGE_FILE_MACHINE_ARM64)",
}

ELF_MACHINES = {
    0x03: "x86 (EM_386)",
    0x28: "ARM (EM_ARM)",
    0x3E: "x86_64 (EM_X86_64)",
    0xB7: "AArch64 (EM_AARCH64)",
    0xF3: "RISC-V (EM_RISCV)",
}

ELF_TYPES = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared Object / PIE)",
    4: "ET_CORE (Core)",
}

CAPABILITY_SYMBOLS: Dict[str, Tuple[str, ...]] = {
    "process_injection": (
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtMapViewOfSection",
        "NtUnmapViewOfSection",
        "QueueUserAPC",
        "SetThreadContext",
    ),
    "in_memory_execution": (
        "VirtualProtect",
        "memfd_create",
        "fexecve",
        "mprotect",
        "/proc/self/mem",
    ),
    "anti_debug_vm": (
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "OutputDebugString",
        "ptrace",
    ),
    "network_io": (
        "WinHttpOpen",
        "WinHttpConnect",
        "InternetOpenUrl",
        "URLDownloadToFile",
        "WSAStartup",
        "getaddrinfo",
    ),
    "persistence": (
        "RegSetValueEx",
        "RegCreateKeyEx",
        "CreateServiceA",
        "CreateServiceW",
        "schtasks",
        "/etc/cron",
        "systemd/system",
    ),
    "crypto_primitives": (
        "CryptEncrypt",
        "CryptDecrypt",
        "BCryptEncrypt",
        "BCryptGenerateSymmetricKey",
        "EVP_DecryptInit",
    ),
}

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,}")
_UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s'\"`<>)]*)?")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


@dataclass
class SectionInfo:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    permissions: str
    entropy: float


@dataclass
class BinaryReport:
    sha256: str
    size_bytes: int
    format: str
    architecture: str
    bitness: int
    entry_point: int
    compile_timestamp_utc: str | None = None
    interpreter: str | None = None
    overall_entropy: float = 0.0
    overlay_bytes: int = 0
    sections: List[SectionInfo] = field(default_factory=list)
    anomalies: List[str] = field(default_factory=list)
    capabilities: Dict[str, List[str]] = field(default_factory=dict)
    urls: List[str] = field(default_factory=list)
    ipv4_addresses: List[str] = field(default_factory=list)
    notable_strings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def extract_strings(data: bytes, limit: int = 4000) -> List[str]:
    found: List[str] = []
    seen = set()
    for match in _ASCII_STR_RE.finditer(data):
        val = match.group(0).decode("ascii", errors="ignore")
        if val not in seen:
            seen.add(val)
            found.append(val)
            if len(found) >= limit:
                return found
    for match in _UTF16LE_STR_RE.finditer(data):
        val = match.group(0).decode("utf-16le", errors="ignore")
        if val not in seen:
            seen.add(val)
            found.append(val)
            if len(found) >= limit:
                return found
    return found


def _scan_capabilities_and_iocs(
    strings: List[str],
) -> Tuple[Dict[str, List[str]], List[str], List[str], List[str]]:
    corpus = "\n".join(strings)
    caps: Dict[str, List[str]] = {}
    for category, needles in CAPABILITY_SYMBOLS.items():
        hits = [sym for sym in needles if sym in corpus]
        if hits:
            caps[category] = hits
    urls = sorted({u.rstrip(".,;'\"") for u in _URL_RE.findall(corpus)})
    ips = sorted(set(_IPV4_RE.findall(corpus)))
    notable = [
        s
        for s in strings
        if any(tok in s.lower() for tok in ("http", "powershell", "cmd.exe", ".dll", "/proc/", "/etc/", "upx"))
    ][:30]
    return caps, urls, ips, notable


def _parse_pe(data: bytes) -> BinaryReport:
    if len(data) < 0x40:
        raise ValueError("Truncated DOS header in PE sample")
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise ValueError("Invalid or out-of-bounds PE e_lfanew offset")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE\\x00\\x00 signature")

    machine, num_sections, ts_raw, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(data) or opt_size < 24:
        raise ValueError("Truncated PE Optional Header")

    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic == 0x10B:
        bitness = 32
        fmt = "PE32 (DLL)" if (characteristics & 0x2000) else "PE32"
    elif magic == 0x20B:
        bitness = 64
        fmt = "PE32+ (DLL)" if (characteristics & 0x2000) else "PE32+"
    else:
        raise ValueError(f"Unsupported PE Optional Header magic: 0x{magic:04x}")

    (entry_rva,) = struct.unpack_from("<I", data, opt_off + 16)
    ts_utc = datetime.fromtimestamp(ts_raw, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    anomalies: List[str] = []
    if ts_raw == 0 or ts_raw > int(datetime(2035, 1, 1, tzinfo=timezone.utc).timestamp()):
        anomalies.append(f"implausible_coff_timestamp ({ts_utc})")

    sec_table_off = opt_off + opt_size
    if num_sections > 96 or sec_table_off + num_sections * 40 > len(data):
        raise ValueError("Invalid or truncated PE section table")

    sections: List[SectionInfo] = []
    max_raw_end = 0
    ep_section: SectionInfo | None = None

    for idx in range(num_sections):
        off = sec_table_off + idx * 40
        raw_name, vsize, vaddr, rsize, roff, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, off)
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or f"sec_{idx}"
        slice_end = min(len(data), roff + rsize) if roff < len(data) else roff
        sec_bytes = data[roff:slice_end] if roff < len(data) and rsize > 0 else b""
        ent = shannon_entropy(sec_bytes)

        r_flag = "R" if (flags & 0x40000000) else "-"
        w_flag = "W" if (flags & 0x80000000) else "-"
        x_flag = "X" if (flags & 0x20000000) else "-"
        perms = f"{r_flag}{w_flag}{x_flag}"

        info = SectionInfo(
            name=name,
            virtual_address=vaddr,
            virtual_size=vsize,
            raw_offset=roff,
            raw_size=rsize,
            permissions=perms,
            entropy=ent,
        )
        sections.append(info)

        if rsize > 0:
            max_raw_end = max(max_raw_end, roff + rsize)
        span = max(vsize, rsize)
        if vaddr <= entry_rva < vaddr + span:
            ep_section = info

        if w_flag == "W" and x_flag == "X":
            anomalies.append(f"rwx_section ({name})")
        if ent >= 7.0 and rsize >= 512:
            anomalies.append(f"high_entropy_section ({name}: {ent})")
        if name.upper().startswith("UPX"):
            anomalies.append(f"packer_section_name ({name})")

    if entry_rva != 0:
        if ep_section is None:
            anomalies.append(f"entry_point_unmapped (0x{entry_rva:x})")
        elif "X" not in ep_section.permissions:
            anomalies.append(f"entry_point_non_executable_section ({ep_section.name})")
        elif ep_section.name not in (".text", "CODE", ".code") and "W" in ep_section.permissions:
            anomalies.append(f"entry_point_in_writable_section ({ep_section.name})")

    overlay = max(0, len(data) - max_raw_end) if max_raw_end > 0 else 0
    if overlay >= 256:
        anomalies.append(f"appended_overlay ({overlay} bytes)")

    strings = extract_strings(data)
    caps, urls, ips, notable = _scan_capabilities_and_iocs(strings)

    return BinaryReport(
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        format=fmt,
        architecture=PE_MACHINES.get(machine, f"0x{machine:04x}"),
        bitness=bitness,
        entry_point=entry_rva,
        compile_timestamp_utc=ts_utc,
        overall_entropy=shannon_entropy(data),
        overlay_bytes=overlay,
        sections=sections,
        anomalies=anomalies,
        capabilities=caps,
        urls=urls,
        ipv4_addresses=ips,
        notable_strings=notable,
    )


def _parse_elf(data: bytes) -> BinaryReport:
    if len(data) < 52:
        raise ValueError("Truncated ELF identification header")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ValueError(f"Unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF endianness: {ei_data}")

    endian = "<" if ei_data == 1 else ">"
    bitness = 32 if ei_class == 1 else 64

    if bitness == 32:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
        )
    else:
        if len(data) < 64:
            raise ValueError("Truncated ELF64 header")
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        )

    anomalies: List[str] = []
    interpreter: str | None = None

    if e_phoff and e_phnum and e_phnum <= 128 and e_phoff + e_phnum * e_phentsize <= len(data):
        for idx in range(e_phnum):
            poff = e_phoff + idx * e_phentsize
            if bitness == 32 and e_phentsize >= 32:
                p_type, p_offset, _, _, p_filesz, _, p_flags, _ = struct.unpack_from(f"{endian}IIIIIIII", data, poff)
            elif bitness == 64 and e_phentsize >= 56:
                p_type, p_flags, p_offset, _, _, p_filesz, _, _ = struct.unpack_from(f"{endian}IIQQQQQQ", data, poff)
            else:
                break
            if p_type == 1 and (p_flags & 0x1) and (p_flags & 0x2):
                anomalies.append(f"rwx_pt_load_segment (index {idx})")
            elif p_type == 3 and p_offset + p_filesz <= len(data) and p_filesz <= 512:
                interpreter = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0].decode("ascii", errors="replace")

    sections: List[SectionInfo] = []
    if e_shoff and e_shnum and e_shnum <= 256 and e_shoff + e_shnum * e_shentsize <= len(data):
        shstr = b""
        if e_shstrndx < e_shnum:
            str_hdr_off = e_shoff + e_shstrndx * e_shentsize
            if bitness == 32 and e_shentsize >= 40:
                _, _, _, _, s_off, s_sz = struct.unpack_from(f"{endian}IIIIII", data, str_hdr_off)
            elif bitness == 64 and e_shentsize >= 64:
                _, _, _, _, s_off, s_sz = struct.unpack_from(f"{endian}IIQQQQ", data, str_hdr_off)
            else:
                s_off, s_sz = 0, 0
            if s_off + s_sz <= len(data):
                shstr = data[s_off : s_off + s_sz]

        for idx in range(e_shnum):
            soff = e_shoff + idx * e_shentsize
            if bitness == 32 and e_shentsize >= 40:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}IIIIII", data, soff
                )
            elif bitness == 64 and e_shentsize >= 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}IIQQQQ", data, soff
                )
            else:
                break
            if sh_type == 0:
                continue
            name = (
                shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if sh_name < len(shstr)
                else f"sh_{idx}"
            )
            sec_bytes = (
                data[sh_offset : min(len(data), sh_offset + sh_size)]
                if sh_type != 8 and sh_offset < len(data) and sh_size > 0
                else b""
            )
            ent = shannon_entropy(sec_bytes)
            r_flag = "R" if (sh_flags & 0x2) else "-"
            w_flag = "W" if (sh_flags & 0x1) else "-"
            x_flag = "X" if (sh_flags & 0x4) else "-"
            perms = f"{r_flag}{w_flag}{x_flag}"

            sections.append(
                SectionInfo(
                    name=name,
                    virtual_address=sh_addr,
                    virtual_size=sh_size,
                    raw_offset=sh_offset,
                    raw_size=sh_size if sh_type != 8 else 0,
                    permissions=perms,
                    entropy=ent,
                )
            )
            if w_flag == "W" and x_flag == "X":
                anomalies.append(f"rwx_elf_section ({name})")
            if ent >= 7.0 and sh_size >= 512:
                anomalies.append(f"high_entropy_section ({name}: {ent})")
    elif e_type in (2, 3) and e_shnum == 0:
        anomalies.append("stripped_section_header_table")

    strings = extract_strings(data)
    caps, urls, ips, notable = _scan_capabilities_and_iocs(strings)

    return BinaryReport(
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        format=f"ELF{bitness} ({ELF_TYPES.get(e_type, f'type={e_type}')})",
        architecture=ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
        bitness=bitness,
        entry_point=e_entry,
        interpreter=interpreter,
        overall_entropy=shannon_entropy(data),
        sections=sections,
        anomalies=anomalies,
        capabilities=caps,
        urls=urls,
        ipv4_addresses=ips,
        notable_strings=notable,
    )


def inspect_binary(data: bytes) -> BinaryReport:
    if len(data) > MAX_BINARY_BYTES:
        raise ValueError(f"Sample exceeds maximum safe inspection size ({MAX_BINARY_BYTES} bytes)")
    if data.startswith(b"MZ"):
        return _parse_pe(data)
    if data.startswith(b"\x7fELF"):
        return _parse_elf(data)
    raise ValueError("Unrecognized binary format (expected PE 'MZ' or ELF '\\x7fELF' magic)")
