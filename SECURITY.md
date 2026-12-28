# Security Policy

## Safe Static Parsing

`pe-elf-inspect` parses binary headers and byte slices strictly in pure Python (`struct` bounds-checked offsets) without loading, mapping, or executing target binaries. Every offset derived from untrusted PE/ELF headers is validated against buffer boundaries and capped at `64 MiB` by default to prevent out-of-bounds reads or memory-amplification attacks from crafted headers.

Always store and inspect live untrusted binaries inside a non-executable directory inside an isolated VM.
