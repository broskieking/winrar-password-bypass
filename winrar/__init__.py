"""WinRaR password bypass toolkit."""

from .rar5 import Archive, ArchiveError, Entry

__version__ = "1.3.0"
__all__ = ["Archive", "ArchiveError", "Entry", "__version__"]
