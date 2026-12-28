from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .inspector import BinaryReport, inspect_binary


def _render_markdown(report: BinaryReport) -> str:
    lines = [
        "# Binary Static Triage Report",
        "",
        f"- **SHA-256:** `{report.sha256}`",
        f"- **Format:** `{report.format}`",
        f"- **Architecture:** `{report.architecture}`",
        f"- **Entry Point:** `0x{report.entry_point:x}`",
        f"- **Size:** `{report.size_bytes}` bytes (overlay: `{report.overlay_bytes}` bytes)",
        f"- **Overall Entropy:** `{report.overall_entropy}`",
    ]
    if report.compile_timestamp_utc:
        lines.append(f"- **COFF Timestamp (UTC):** `{report.compile_timestamp_utc}`")
    if report.interpreter:
        lines.append(f"- **ELF Interpreter:** `{report.interpreter}`")

    lines.extend(["", "## Structural & Packing Anomalies"])
    if report.anomalies:
        lines.extend(f"- `{item}`" for item in report.anomalies)
    else:
        lines.append("- None flagged")

    lines.extend(["", "## Sections", "", "| Name | VAddr | RawSize | Perms | Entropy |", "|---|---:|---:|:---:|---:|"])
    for sec in report.sections:
        lines.append(
            f"| `{sec.name}` | `0x{sec.virtual_address:x}` | `{sec.raw_size}` | `{sec.permissions}` | `{sec.entropy}` |"
        )

    lines.extend(["", "## Imported / Embedded Capability Signals"])
    if report.capabilities:
        for cat, syms in report.capabilities.items():
            lines.append(f"- **{cat}:** {', '.join(f'`{s}`' for s in syms)}")
    else:
        lines.append("- None matched")

    lines.extend(["", "## Extracted Network Indicators"])
    lines.append("- **URLs:** " + (", ".join(f"`{u}`" for u in report.urls) or "none"))
    lines.append("- **IPv4:** " + (", ".join(f"`{ip}`" for ip in report.ipv4_addresses) or "none"))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pe-elf-inspect",
        description="Zero-execution PE and ELF static binary triage inspector.",
    )
    parser.add_argument("path", type=Path, help="Path to PE or ELF binary sample")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)

    if not args.path.is_file():
        print(f"error: file not found: {args.path}", file=sys.stderr)
        return 2

    try:
        report = inspect_binary(args.path.read_bytes())
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
