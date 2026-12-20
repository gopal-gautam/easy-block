"""Generates Easy Block's icon: assets/icon/easy-block.ico and easy-block-256.png.

Usage (from anywhere):  python assets/icon/make_icon.py     (needs Pillow)

A solid blue shield with a white rim and a dark outer edge, so it reads on both
dark and light taskbars. Sizes of 32 px and up carry a bold "blocked" mark
(ring with a slash); smaller sizes stay a plain shield so they remain crisp.
Each size is drawn at 8x and downscaled with LANCZOS.
"""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent
SIZES = [16, 24, 32, 48, 64, 256]
SS = 8  # supersampling factor
BASE = 256  # design grid

EDGE = (11, 31, 74, 255)  # dark navy outer edge
RIM = (255, 255, 255, 255)  # white rim
FILL = (24, 104, 232, 255)  # saturated blue
MARK = (255, 255, 255, 255)


def shield(scale, inset):
    """Shield polygon on the 256 grid, shrunk by `inset`, scaled by `scale`."""
    top, bottom = 14 + inset, 246 - inset
    left, right = 28 + inset, 228 - inset
    mid = 128
    shoulder = 64 + inset * 0.3
    pts = [
        (left, top + 22),
        (mid, top),
        (right, top + 22),
        (right, shoulder + 40),
    ]
    # curved lower sides down to the tip
    steps = 24
    for i in range(1, steps + 1):
        t = i / steps
        x = right - (right - mid) * (t**1.6)
        y = shoulder + 40 + (bottom - shoulder - 40) * t
        pts.append((x, y))
    for i in range(steps - 1, -1, -1):
        t = i / steps
        x = left + (mid - left) * (t**1.6)
        y = shoulder + 40 + (bottom - shoulder - 40) * t
        pts.append((x, y))
    return [(x * scale, y * scale) for x, y in pts]


def render(size):
    scale = size * SS / BASE
    img = Image.new("RGBA", (size * SS, size * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon(shield(scale, 0), fill=EDGE)
    d.polygon(shield(scale, 10), fill=RIM)
    d.polygon(shield(scale, 24), fill=FILL)
    if size >= 32:
        cx, cy, r = 128 * scale, 118 * scale, 46 * scale
        w = 16 * scale
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=MARK, width=round(w))
        k = r * 0.62  # keeps the square line ends inside the ring
        d.line([(cx - k, cy + k), (cx + k, cy - k)], fill=MARK, width=round(w))
    return img.resize((size, size), Image.LANCZOS)


def main():
    images = {s: render(s) for s in SIZES}
    images[256].save(OUT / "easy-block-256.png")
    images[256].save(
        OUT / "easy-block.ico",
        format="ICO",
        sizes=[(s, s) for s in SIZES],
        append_images=[images[s] for s in SIZES if s != 256],
    )
    print("wrote", OUT / "easy-block.ico", "and", OUT / "easy-block-256.png")


if __name__ == "__main__":
    main()
