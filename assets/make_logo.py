"""
Builds OPOSITE's icon/favicon files from the real logo artwork - the
"flipped O with a slash" mark on a black rounded-square plate, gold on
black, matching the Zyron Studio family. The source art lives at
assets/logo_source.png (a square crop of the icon mark); this script
just resizes it into every size the app/site/build actually need.

Run whenever the source art changes:
    python3 assets/make_logo.py

Produces, all in this folder:
    logo.png       - 512x512 master
    logo_192.png   - for the website header
    favicon.png    - 64x64, for the website tab icon
    icon.ico       - multi-size Windows icon, for the .exe (PyInstaller)
"""

from PIL import Image
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "logo_source.png")


def main():
    master = Image.open(SOURCE).convert("RGBA").resize((512, 512), Image.LANCZOS)
    master.save(os.path.join(HERE, "logo.png"))
    master.resize((192, 192), Image.LANCZOS).save(os.path.join(HERE, "logo_192.png"))
    master.resize((64, 64), Image.LANCZOS).save(os.path.join(HERE, "favicon.png"))

    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    master.save(
        os.path.join(HERE, "icon.ico"),
        format="ICO",
        sizes=[(s, s) for s in ico_sizes],
    )
    print("Wrote logo.png, logo_192.png, favicon.png, icon.ico to", HERE)


if __name__ == "__main__":
    main()
