# /// script
# requires-python = ">=3.11"
# dependencies = ["pillow"]
# ///
"""Audit local meeting pairs. Coordinates are half-open, ordered left to right."""
import hashlib
import json
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

samples = Path(__file__).parent / "sample-eval"
# Include cheek/ear fragments on turned heads, exclude wall prints and pure backs.
labels = {
    "staff": [
        (51, 241, 83, 281), (308, 295, 338, 346), (344, 254, 369, 298),
        (558, 145, 573, 169), (624, 156, 666, 201), (696, 384, 731, 429),
        (752, 238, 807, 301), (1016, 299, 1075, 382),
    ],
    "group": [
        (60, 318, 95, 365), (148, 500, 176, 550), (182, 173, 224, 215),
        (476, 239, 515, 283), (680, 198, 710, 235), (750, 454, 775, 506),
        (759, 187, 795, 226), (941, 232, 977, 270), (1036, 261, 1077, 301),
        (1094, 404, 1158, 480), (1171, 300, 1200, 350),
    ],
    "work": [
        (139, 307, 211, 391), (487, 294, 559, 381),
        (718, 294, 794, 392), (923, 271, 981, 410),
    ],
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(folder, name, boxes):
    stem = "meeting-" + name
    output = folder / (stem + "-masked.png")
    receipt = json.loads((folder / (stem + "-receipt.json")).read_text())
    assert receipt["input_sha256"] == digest(samples / (stem + ".jpg"))
    assert receipt["output_sha256"] == digest(output)
    image = Image.open(output).convert("RGBA")
    assert image.size == Image.open(samples / (stem + ".jpg")).size
    black = Image.new("RGBA", image.size, (0, 0, 0, 255))
    diff = ImageChops.difference(image, black)
    outside = Image.new("L", image.size, 255)
    misses = []
    for idx, (l, t, r, b) in enumerate(boxes, 1):
        if diff.crop((l, t, r, b)).getbbox(alpha_only=False):
            misses.append(idx)
        ImageDraw.Draw(outside).rectangle((l, t, r-1, b-1), fill=0)
    red, green, blue, alpha = diff.split()
    mask = ImageChops.lighter(ImageChops.lighter(red, green), ImageChops.lighter(blue, alpha))
    excess = mask.histogram(mask=outside)[0] / outside.histogram()[255]
    print(folder.name, name, len(misses), "/", len(boxes), misses, f"{excess:.2%}")


if __name__ == "__main__":
    for name, boxes in labels.items():
        for folder in [samples, Path(sys.argv[1])]:
            measure(folder, name, boxes)
