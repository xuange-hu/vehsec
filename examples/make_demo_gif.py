#!/usr/bin/env python3
"""Offline renderer for the README demo GIF and the GitHub social preview image.

No screen recording, no asciinema, no terminal emulator: it runs the *real*
``vehsec`` commands, captures their output, and renders it into an animated
terminal GIF with Pillow. Deterministic and reproducible in CI.

    python examples/make_demo_gif.py              # writes docs/demo.gif + social-preview.png
    python examples/make_demo_gif.py --gif-only
    python examples/make_demo_gif.py --social-only
    python examples/make_demo_gif.py --short      # ~15 s, 3 scenes, docs/demo-short.gif
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
FONT_PATHS = [
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]

# --- palette (GitHub dark) -------------------------------------------------- #
BG = (13, 17, 23)
BAR = (22, 27, 34)
FG = (201, 209, 217)
PROMPT = (126, 231, 135)     # green
CMD = (230, 237, 243)        # white
ACCENT = (121, 192, 255)     # blue  (hex values / results)
DIM = (110, 118, 129)
DOTS = [(255, 95, 86), (255, 189, 46), (39, 201, 63)]

W, H = 920, 520
BAR_H = 44
PAD = 18
FONT_SIZE = 15
LINE_H = 21
MAX_CHARS = 94

# The scenes: real commands, real output.
SCENES = [
    ["can", "analyze", "--file", "examples/sample_candump.log"],
    ["seedkey", "solve", "--vendor", "training_rotate", "--seed", "0102"],
    ["uds", "read", "--did", "0xF190"],
    ["j1939", "decode", "--id", "0x18F00400", "--data", "FFFFFFFF0010FFFF"],
    ["icsim", "demo", "--kmh", "250"],
]

# A 15-second cut for README previews and short-form posts. It keeps the
# narrative arc — find the signal, unlock diagnostics, read it — and drops
# the two supporting decoders. Same real commands, same renderer.
SHORT_SCENES = SCENES[:3]
SHORT_DURATION_MS = 15_000


def load_font(size: int):
    from PIL import ImageFont  # optional: only asset generation needs Pillow

    for p in FONT_PATHS:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def _has_cjk(line: str) -> bool:
    """Cascadia Mono cannot render CJK; such lines would draw as tofu boxes."""
    return any(0x2E80 <= ord(c) <= 0x9FFF or 0xFF00 <= ord(c) <= 0xFFEF for c in line)


def run_scene(argv: list[str]) -> list[str]:
    """Run a vehsec command and return its captured output lines."""
    env = dict(os.environ, COLUMNS="88", TERM="dumb", NO_COLOR="1")
    proc = subprocess.run(
        [sys.executable, "-m", "vehsec.cli", *argv],
        cwd=ROOT, capture_output=True, text=True, env=env, timeout=60,
    )
    text = (proc.stdout or "") + (proc.stderr or "")
    lines = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if _has_cjk(line):
            continue
        lines.append(line[:MAX_CHARS] if len(line) > MAX_CHARS else line)
    return lines or ["(no output)"]


def color_for(line: str) -> tuple[int, int, int]:
    if line.startswith("$ "):
        return PROMPT
    if line.startswith("->") or " OK " in line or line.strip().startswith("OK"):
        return ACCENT
    if line.startswith("#") or not line.strip():
        return DIM
    return FG


MAX_LINES = (H - BAR_H - 2 * PAD) // LINE_H  # visible rows; older lines scroll off


def render_frame(lines: list[tuple[str, tuple[int, int, int]]], font):
    from PIL import Image, ImageDraw

    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, BAR_H], fill=BAR)
    for i, c in enumerate(DOTS):
        x = 18 + i * 20
        d.ellipse([x, BAR_H // 2 - 5, x + 10, BAR_H // 2 + 5], fill=c)
    title = "vehsec — bash"
    d.text((W // 2 - d.textlength(title, font=font) / 2, BAR_H // 2 - 8),
           title, font=font, fill=DIM)

    y = BAR_H + PAD
    for text, color in lines[-MAX_LINES:]:
        d.text((PAD, y), text, font=font, fill=color)
        y += LINE_H
    return img


def fit_duration(durations: list[int], target_ms: int) -> list[int]:
    """Scale a frame timeline to a fixed length without dropping frames.

    GIF stores frame delays in hundredths of a second: a 66 ms frame is
    written back as 60 ms. Sixty-nine frames therefore lost 330 ms without
    any warning. Quantise the whole timeline to 10 ms *before* fitting so the
    bytes on disk really add up to the advertised length.
    """
    total = sum(durations)
    if total == 0:
        return durations
    quantum = 10 if target_ms >= 10 else 1
    scale = target_ms / total
    scaled = [max(quantum, round(d * scale / quantum) * quantum)
              for d in durations]
    order = sorted(range(len(scaled)), key=lambda i: (-scaled[i], i))
    delta = target_ms - sum(scaled)
    i = 0
    while delta and i < 100_000:
        idx = order[i % len(order)]
        step = quantum if delta > 0 else -quantum
        if scaled[idx] + step >= quantum:
            scaled[idx] += step
            delta -= step
        i += 1
    return scaled


def make_gif(out: Path, scenes: list[list[str]] | None = None,
             target_ms: int | None = None, *, optimize: bool = True) -> int:
    from PIL import Image

    font = load_font(FONT_SIZE)
    frames: list = []
    durations: list[int] = []
    screen: list[tuple[str, tuple[int, int, int]]] = []

    for argv in scenes if scenes is not None else SCENES:
        cmd = "vehsec " + " ".join(argv)
        try:
            out_lines = run_scene(argv)
        except Exception as e:  # noqa: BLE001
            out_lines = [f"(demo capture failed: {e})"]

        # typing animation
        for i in range(3, len(cmd) + 3, 3):
            frames.append(render_frame(screen + [("$ " + cmd[:i], CMD)], font))
            durations.append(45)
        screen.append(("$ " + cmd, PROMPT))
        frames.append(render_frame(screen, font))
        durations.append(220)

        # output reveal
        for line in out_lines[:12]:
            screen.append((line, color_for(line)))
            frames.append(render_frame(screen, font))
            durations.append(90)
        frames.append(render_frame(screen, font))
        durations.append(900)
        screen.append(("", DIM))

    # hold the final frame a little longer
    for _ in range(3):
        frames.append(render_frame(screen, font))
        durations.append(1200)

    if target_ms is not None:
        durations = fit_duration(durations, target_ms)

    out.parent.mkdir(parents=True, exist_ok=True)
    first = frames[0].convert("P", palette=Image.ADAPTIVE, colors=64)
    rest = [f.convert("P", palette=Image.ADAPTIVE, colors=64) for f in frames[1:]]
    # disposal=2 (restore to background) keeps every frame self-contained, so the
    # animation composites correctly in browsers and in frame-by-frame extraction.
    # optimize=False matters for the timed short cut: Pillow's frame merger can
    # discard the duration of adjacent identical frames, silently shortening it.
    first.save(out, save_all=True, append_images=rest, duration=durations,
               loop=0, optimize=optimize, disposal=2)
    return len(frames)


def make_social(out: Path) -> None:
    from PIL import Image, ImageDraw

    font_big = load_font(64)
    font_mid = load_font(28)
    font_small = load_font(22)
    img = Image.new("RGB", (1280, 640), BG)
    d = ImageDraw.Draw(img)

    # accent bar
    d.rectangle([0, 0, 1280, 8], fill=(63, 185, 80))
    # subtle grid of "CAN" boxes on the right
    for i in range(6):
        x = 860 + (i % 3) * 120
        y = 380 + (i // 3) * 90
        d.rectangle([x, y, x + 100, y + 70], outline=(48, 54, 61), width=2)

    d.text((80, 180), "vehsec", font=font_big, fill=CMD)
    d.text((80, 270), "Vehicle Security Toolkit", font=font_mid, fill=ACCENT)
    d.text((80, 320), "CAN  ·  UDS  ·  Seed-Key  ·  V2X  ·  ICSim  ·  DoIP  ·  DBC  ·  J1939  ·  ISO-TP",
           font=font_small, fill=FG)
    d.text((80, 380), "One core library, three surfaces: CLI · TUI · MCP server.",
           font=font_small, fill=FG)
    d.text((80, 420), "Runs on a virtual CAN bus — no car required.",
           font=font_small, fill=PROMPT)
    d.text((80, 540), "github.com/xuange-hu/vehsec", font=font_small, fill=DIM)

    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gif-only", action="store_true")
    ap.add_argument("--social-only", action="store_true")
    ap.add_argument("--short", action="store_true",
                    help="render a deterministic ~15 s, 3-scene GIF instead of the full demo")
    ap.add_argument("--gif-out", default=None)
    ap.add_argument("--social-out", default=str(ROOT / "docs" / "social-preview.png"))
    args = ap.parse_args()

    gif_out = Path(args.gif_out) if args.gif_out else ROOT / "docs" / (
        "demo-short.gif" if args.short else "demo.gif")

    if not args.social_only:
        n = make_gif(
            gif_out,
            scenes=SHORT_SCENES if args.short else None,
            target_ms=SHORT_DURATION_MS if args.short else None,
            optimize=not args.short,
        )
        print(f"[+] wrote {gif_out} ({n} frames)")
    if not args.gif_only:
        make_social(Path(args.social_out))
        print(f"[+] wrote {args.social_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
