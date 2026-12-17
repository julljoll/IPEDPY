"""
Suite de parsers forenses de escritorio (migración a Python puro de módulos
de iped-parsers de IPED/Java):

- LNKParser:      Shell Link (.lnk) MS-SHLLINK
- EVTXParser:     Windows Event Log (MS-EVEFMT + BinXml)
- UsnJrnlParser:  NTFS USN Change Journal ($UsnJrnl:$J)
- PrefetchParser: Windows Prefetch (#LITELOAD, XP-11)
- MftParser:      NTFS $MFT (atributos resident y non-resident)
- OLEParser:      Resumen de propiedades OLE (PS property sets) DOC/XLS/PPT
"""

from ipedpy.parsers.desktop.evtx_parser import EVTXParser
from ipedpy.parsers.desktop.lnk_parser import LNKParser
from ipedpy.parsers.desktop.mft_parser import MftParser
from ipedpy.parsers.desktop.ole_parser import OLEParser
from ipedpy.parsers.desktop.prefetch_parser import PrefetchParser
from ipedpy.parsers.desktop.usnjrnl_parser import UsnJrnlParser

DESKTOP_PARSERS = [
    LNKParser(),
    EVTXParser(),
    UsnJrnlParser(),
    PrefetchParser(),
    MftParser(),
    OLEParser(),
]

__all__ = [
    "DESKTOP_PARSERS",
    "EVTXParser",
    "LNKParser",
    "MftParser",
    "OLEParser",
    "PrefetchParser",
    "UsnJrnlParser",
]
