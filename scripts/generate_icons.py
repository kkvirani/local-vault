#!/usr/bin/env python3
"""Offline PNG icon generator for LocalVault Chrome extension (Python stdlib only)."""

from __future__ import annotations

import math
from pathlib import Path
import struct
import zlib


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _encode_png(width: int, height: int, rgba_rows: list[bytes]) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rgba_rows)
    idat = zlib.compress(raw, level=9)
    return sig + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def render_icon(size: int, locked: bool) -> bytes:
    """Draw a crisp rounded shield/padlock icon at any resolution."""
    bg = (71, 85, 105, 255) if locked else (37, 99, 235, 255)
    border = (148, 163, 184, 255) if locked else (147, 197, 253, 255)
    fg = (248, 250, 252, 255)
    keyhole = (15, 23, 42, 255)

    rows: list[bytes] = []
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    r_corner = size * 0.22

    for y in range(size):
        row = bytearray()
        ny = (y + 0.5) / size
        for x in range(size):
            nx = (x + 0.5) / size
            # Rounded square background SDF
            dx = max(abs(x - cx) - (size / 2.0 - r_corner - 0.5), 0.0)
            dy = max(abs(y - cy) - (size / 2.0 - r_corner - 0.5), 0.0)
            dist = math.hypot(dx, dy) - r_corner

            if dist > 0.5:
                px = (0, 0, 0, 0)
            else:
                px = border if dist > -max(1.0, size * 0.06) else bg

                # Padlock body: nx in [0.27, 0.73], ny in [0.46, 0.78]
                if 0.27 <= nx <= 0.73 and 0.46 <= ny <= 0.78:
                    px = fg
                    # Keyhole circle + stem
                    if math.hypot(nx - 0.5, ny - 0.59) <= 0.065:
                        px = keyhole
                    elif 0.47 <= nx <= 0.53 and 0.59 <= ny <= 0.70:
                        px = keyhole

                # Padlock shackle arc centered at (0.5, 0.46)
                sh_r = math.hypot(nx - 0.5, ny - 0.46)
                if ny <= 0.47 and 0.12 <= sh_r <= 0.20:
                    # Slight gap on right side when unlocked to signal unlocked state
                    if locked or not (nx > 0.56 and ny > 0.36):
                        px = fg

            row.extend(px)
        rows.append(bytes(row))
    return _encode_png(size, size, rows)


def main() -> None:
    icons_dir = Path(__file__).resolve().parent.parent / "extension" / "icons"
    icons_dir.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 48, 128):
        (icons_dir / f"icon{size}.png").write_bytes(render_icon(size, locked=False))
        (icons_dir / f"icon{size}_locked.png").write_bytes(render_icon(size, locked=True))
    print(f"Generated 8 offline PNG icons in {icons_dir}")


if __name__ == "__main__":
    main()
