"""Pack the staged PNGs into icon.ico and icon.icns.

Usage: python -I pack-icons.py <stage-dir>
Both containers only wrap PNG data, so no native tool is needed.
"""
import pathlib
import struct
import sys

stage = pathlib.Path(sys.argv[1])
iconset = stage / "icon.iconset"


def png(*path):
    return pathlib.Path(stage, *path).read_bytes()


# ICO: one directory entry per image; every image is stored as PNG.
ico_sizes = [16, 24, 32, 48, 64, 128, 256]
entries, blobs = b"", []
for index, size in enumerate(ico_sizes):
    # Windows expects a filled tile, so the .ico uses the full-bleed renders.
    data = png(f"full-{size}.png")
    blobs.append(data)
    entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), 6 + 16 * len(ico_sizes) + sum(len(b) for b in blobs[:-1]))
ico = struct.pack("<HHH", 0, 1, len(ico_sizes)) + entries + b"".join(blobs)
(stage / "icon.ico").write_bytes(ico)

# ICNS: 'icns' header plus [type][length][PNG] chunks.
icns_types = {
    "ic07": ("icon_128x128.png",),
    "ic08": ("icon_256x256.png",),
    "ic09": ("icon_512x512.png",),
    "ic10": ("full-1024.png",),
    "ic11": ("icon_32x32@2x.png",),
    "ic12": ("icon_32x32.png",),
    "ic13": ("icon_256x256@2x.png",),
    "ic14": ("icon_512x512@2x.png",),
}
chunks = b""
for kind, (name,) in icns_types.items():
    path = stage / name if name.startswith("full-") else iconset / name
    data = path.read_bytes()
    chunks += kind.encode("ascii") + struct.pack(">I", len(data) + 8) + data
(stage / "icon.icns").write_bytes(b"icns" + struct.pack(">I", len(chunks) + 8) + chunks)

for name in ("icon.ico", "icon.icns"):
    data = (stage / name).read_bytes()
    print(name, len(data), "bytes")
print("ico images:", ico_sizes)
