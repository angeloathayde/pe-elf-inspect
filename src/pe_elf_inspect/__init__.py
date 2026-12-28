"""Static zero-execution PE and ELF binary triage library."""

from .inspector import BinaryReport, SectionInfo, inspect_binary

__all__ = ["BinaryReport", "SectionInfo", "inspect_binary"]
__version__ = "0.1.4"
