"""
Generates OPOSITE's logo and icon files from code (no external design
tool needed) - black-and-gold, matching the Zyron Studio look, with a
code/terminal mark so it reads as a security/dev tool at a glance.

Run once (or whenever the design changes):
    python3 assets/make_logo.py

Produces, all in this folder:
    logo.png       - 512x512 master, transparent background
    logo_192.png   - for the website
    favicon.png    - 64x64, for the website tab icon
    icon.ico       - multi-size Windows icon, for the .exe (PyInstaller)
"""

from PIL import Image, ImageDraw, ImageFont
import os

HERE = os.path.dirname(os.path.abspath(__file__))

GOLD = (212, 175, 55, 255)
GOLD_SOFT = (235, 205, 120, 255)
BLACK = (10, 10, 10, 255)


def _font(size: int):
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def make_master(size: int = 512) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded black square plate
    pad = int(size * 0.04)
    radius = int(size * 0.22)
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad], radius=radius, fill=BLACK
    )

    # Thin gold border ring
    border_w = max(2, int(size * 0.012))
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad], radius=radius,
        outline=GOLD, width=border_w,
    )

    # Mark: "</>" - a code bracket, in gold, centered
    mark = "</>"
    font = _font(int(size * 0.34))
    bbox = draw.textbbox((0, 0), mark, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x = (size - tw) / 2 - bbox[0]
    y = (size - th) / 2 - bbox[1] - size * 0.045
    draw.text((x, y), mark, font=font, fill=GOLD_SOFT)

    # Small underline accent (reads as a cursor / prompt bar)
    bar_w = int(size * 0.30)
    bar_h = max(3, int(size * 0.025))
    bar_x = (size - bar_w) / 2
    bar_y = size * 0.70
    draw.rounded_rectangle(
        [bar_x, bar_y, bar_x + bar_w, bar_y + bar_h],
        radius=bar_h / 2, fill=GOLD,
    )

    return img


def main():
    master = make_master(512)
    master.save(os.path.join(HERE, "logo.png"))
    master.resize((192, 192), Image.LANCZOS).save(os.path.join(HERE, "logo_192.png"))
    master.resize((64, 64), Image.LANCZOS).save(os.path.join(HERE, "favicon.png"))

    # Windows .ico wants several sizes baked into one file
    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    master.save(
        os.path.join(HERE, "icon.ico"),
        format="ICO",
        sizes=[(s, s) for s in ico_sizes],
    )
    print("Wrote logo.png, logo_192.png, favicon.png, icon.ico to", HERE)


if __name__ == "__main__":
    main()
