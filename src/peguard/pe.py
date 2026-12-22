"""Bounded PE header validation before expensive scanning.

This is a format gate, not a full PE parser. It reads only header bytes and
rejects obviously malformed inputs without executing any content.
"""

from dataclasses import dataclass
from pathlib import Path
import struct


@dataclass(frozen=True)
class PeInfo:
    machine: int
    kind: str
    sections: int


class InvalidPE(ValueError):
    pass


def identify_pe(path: Path) -> PeInfo:
    size = path.stat().st_size
    if size < 0x40:
        raise InvalidPE("too small for DOS header")
    with path.open("rb") as stream:
        dos = stream.read(0x40)
        if dos[:2] != b"MZ":
            raise InvalidPE("missing MZ signature")
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        if pe_offset < 0x40 or pe_offset > min(size - 26, 1024 * 1024):
            raise InvalidPE("PE header offset out of bounds")
        stream.seek(pe_offset)
        header = stream.read(26)
        if len(header) != 26 or header[:4] != b"PE\0\0":
            raise InvalidPE("missing PE signature")
        machine, sections = struct.unpack_from("<HH", header, 4)
        optional_size = struct.unpack_from("<H", header, 20)[0]
        magic = struct.unpack_from("<H", header, 24)[0]
        if sections == 0 or sections > 96:
            raise InvalidPE("invalid section count")
        if optional_size < 2 or pe_offset + 24 + optional_size > size:
            raise InvalidPE("optional header out of bounds")
        if magic == 0x10B:
            kind = "PE32"
        elif magic == 0x20B:
            kind = "PE32+"
        else:
            raise InvalidPE("unsupported optional header magic")
        if pe_offset + 24 + optional_size + sections * 40 > size:
            raise InvalidPE("section table out of bounds")
        return PeInfo(machine=machine, kind=kind, sections=sections)
