# pe-elf-inspect

Pure-Python, zero-dependency static binary triage tool for **PE32 / PE32+ (Windows)** and **ELF32 / ELF64 (Linux)** executables and shared libraries.

## Capabilities

- **Header & Section Geometry:** Parses COFF/Optional headers and section tables on PE binaries, and ELF headers, `PT_LOAD`/`PT_INTERP` program segments, and `.shstrtab`-resolved sections on ELF binaries with strict bounds validation.
- **Packing & Structural Anomaly Detection:**
  - Per-section Shannon entropy scoring (`>= 7.0` high-entropy packed/encrypted payload detection, UPX/custom section naming).
  - Writable + Executable (`RWX`) section and `PT_LOAD` (`PF_W | PF_X`) segment detection.
  - Entry-point outside primary executable code section or pointing into high-entropy/writable regions.
  - Appended overlay data detection past the end of mapped raw sections.
- **Capability & Indicator Triage:** Extracts ASCII and UTF-16LE strings, maps Windows Win32/NTAPI and Linux libc/syscall symbols to behavioral categories (`process_injection`, `anti_debug_vm`, `in_memory_execution`, `network_io`, `persistence`, `crypto_primitives`), and extracts URLs and IPv4 indicators.

## Usage

```bash
pip install -e .

pe-elf-inspect /path/to/sample.bin --format markdown
pe-elf-inspect /path/to/sample.bin --format json
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
