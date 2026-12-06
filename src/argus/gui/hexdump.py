"""Mise en forme hexadécimale (sans Qt, testée seule)."""

from __future__ import annotations

WIDTH = 16


def printable(byte: int) -> str:
    return chr(byte) if 0x20 <= byte < 0x7F else "."


def format_hex(data: bytes, base: int = 0) -> str:
    """Une ligne par 16 octets : position, octets en deux groupes de 8, transcription ASCII (comme `xxd`/`hexdump -C`)."""
    lines = []
    for start in range(0, len(data), WIDTH):
        chunk = data[start : start + WIDTH]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hexpart = f"{left:<23}  {right:<23}"
        lines.append(f"{base + start:08x}  {hexpart}  |{''.join(printable(b) for b in chunk)}|")
    return "\n".join(lines)
