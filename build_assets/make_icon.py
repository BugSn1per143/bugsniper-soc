"""
make_icon.py
------------
Generates the BugSniper SOC app icon (a dark + aqua shield with a radar/scan
sweep) as a multi-resolution Windows .ico. Matches the dashboard accent #1fe5d0.
Run: python build_assets/make_icon.py
"""
import math
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "soc.ico"
ACCENT = (31, 229, 208, 255)      # #1fe5d0 aqua
ACCENT_DIM = (31, 229, 208, 70)
BG_TOP = (12, 20, 30)             # deep navy
BG_BOT = (6, 12, 20)
WHITE = (230, 250, 248, 255)

S = 512  # master render size, downscaled into the .ico


def shield_polygon(cx, cy, w, h):
    """A classic security-shield outline centered at (cx, cy)."""
    half = w / 2
    top = cy - h / 2
    bot = cy + h / 2
    shoulder = top + h * 0.30
    waist = top + h * 0.62
    return [
        (cx, top),
        (cx + half, shoulder),
        (cx + half, waist),
        (cx, bot),
        (cx - half, waist),
        (cx - half, shoulder),
    ]


def main():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # rounded dark background tile with a subtle vertical gradient
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        t = y / S
        r = int(BG_TOP[0] + (BG_BOT[0] - BG_TOP[0]) * t)
        g = int(BG_TOP[1] + (BG_BOT[1] - BG_TOP[1]) * t)
        b = int(BG_TOP[2] + (BG_BOT[2] - BG_TOP[2]) * t)
        gd.line([(0, y), (S, y)], fill=(r, g, b, 255))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=110, fill=255)
    img.paste(grad, (0, 0), mask)

    cx, cy = S / 2, S / 2 + 6
    sw, sh = S * 0.62, S * 0.72

    # outer aqua glow ring of the shield
    poly = shield_polygon(cx, cy, sw, sh)
    d.line(poly + [poly[0]], fill=ACCENT_DIM, width=26, joint="curve")
    d.line(poly + [poly[0]], fill=ACCENT, width=12, joint="curve")

    # faint inner fill
    d.polygon(poly, fill=(31, 229, 208, 26))

    # radar sweep: concentric arcs + a sweep wedge centered in the shield
    rc, ry = cx, cy - S * 0.02
    for rr in (S * 0.10, S * 0.17, S * 0.24):
        d.ellipse([rc - rr, ry - rr, rc + rr, ry + rr], outline=ACCENT_DIM, width=5)
    # crosshair lines
    d.line([(rc - S * 0.24, ry), (rc + S * 0.24, ry)], fill=ACCENT_DIM, width=4)
    d.line([(rc, ry - S * 0.24), (rc, ry + S * 0.24)], fill=ACCENT_DIM, width=4)
    # sweep wedge
    sweep = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sweep)
    sd.pieslice([rc - S * 0.24, ry - S * 0.24, rc + S * 0.24, ry + S * 0.24],
                start=-90, end=-40, fill=(31, 229, 208, 90))
    img.alpha_composite(sweep)
    # blip
    bx = rc + S * 0.18 * math.cos(math.radians(-58))
    by = ry + S * 0.18 * math.sin(math.radians(-58))
    d.ellipse([bx - 9, by - 9, bx + 9, by + 9], fill=WHITE)

    # redraw shield outline on top so it stays crisp over the radar
    d.line(poly + [poly[0]], fill=ACCENT, width=12, joint="curve")

    sizes = [16, 24, 32, 48, 64, 128, 256]
    icons = [img.resize((s, s), Image.LANCZOS) for s in sizes]
    icons[0].save(OUT, format="ICO", sizes=[(s, s) for s in sizes],
                  append_images=icons[1:])
    # also drop a PNG preview
    img.resize((256, 256), Image.LANCZOS).save(OUT.with_suffix(".png"))
    print(f"wrote {OUT} ({', '.join(str(s) for s in sizes)} px)")


if __name__ == "__main__":
    main()
