#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Automatic HiDPI & Live Display Scaling Helper.

Detects the active display's pixel geometry and physical EDID size via `xrandr`,
computes an ergonomic fractional UI scale factor (1.0 .. 2.5), and applies it
consistently across:
  1. X11 / GTK3 / Openbox via `xrdb -merge` (`Xft.dpi`) and scaled top bar margin
  2. Sparrow Wallet (JavaFX) via `-Dglass.gtk.uiScale=<scale>` in `sparrow-kiosk-launch`

State lives exclusively in ephemeral RAM (`/tmp/sparrow-ui-scale` and
`/tmp/sparrow-openbox-rc.xml`).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SCALE_FILE = Path("/tmp/sparrow-ui-scale")
OPENBOX_TEMPLATE = Path("/usr/lib/sparrow-kiosk/openbox-rc.xml")
OPENBOX_RUNTIME = Path("/tmp/sparrow-openbox-rc.xml")

SCALE_STEPS: tuple[float, ...] = (1.0, 1.25, 1.5, 1.75, 2.0, 2.25, 2.5)
BASE_DPI = 96.0
TARGET_LOGICAL_DPI = 104.0
BASE_BAR_HEIGHT = 44
MIN_LOGICAL_WIDTH = 900
MIN_LOGICAL_HEIGHT = 520

# Match lines like:
#   eDP-1 connected primary 1920x1080+0+0 (normal ...) 309mm x 174mm
#   Virtual-1 connected 1280x720+0+0 (normal ...) 0mm x 0mm
_XRANDR_LINE_RE = re.compile(
    r"^\S+\s+connected\s+(?P<primary>primary\s+)?(?P<w>\d+)x(?P<h>\d+)\+\d+\+\d+.*?"
    r"(?:(?P<wmm>\d+)mm\s*x\s*(?P<hmm>\d+)mm)?\s*$"
)


def parse_xrandr_primary(xrandr_output: str) -> tuple[int, int, int, int] | None:
    """Return (width_px, height_px, width_mm, height_mm) for primary/first active output."""
    fallback: tuple[int, int, int, int] | None = None
    for line in xrandr_output.splitlines():
        m = _XRANDR_LINE_RE.match(line)
        if not m:
            continue
        w = int(m.group("w"))
        h = int(m.group("h"))
        wmm = int(m.group("wmm")) if m.group("wmm") else 0
        hmm = int(m.group("hmm")) if m.group("hmm") else 0
        info = (w, h, wmm, hmm)
        if m.group("primary"):
            return info
        if fallback is None:
            fallback = info
    return fallback


def allowed_scales_for_screen(width_px: int, height_px: int) -> list[float]:
    """Return discrete scale steps that keep logical workspace >= 900x520."""
    allowed = [
        s
        for s in SCALE_STEPS
        if (width_px / s) >= MIN_LOGICAL_WIDTH and (height_px / s) >= MIN_LOGICAL_HEIGHT
    ]
    return allowed or [1.0]


def compute_auto_scale(
    width_px: int,
    height_px: int,
    width_mm: int = 0,
    height_mm: int = 0,
) -> float:
    """Choose a comfortable, crisp UI scale factor for the detected screen."""
    allowed = allowed_scales_for_screen(width_px, height_px)

    if width_mm >= 100 and height_mm >= 60:
        dpi_x = width_px / (width_mm / 25.4)
        dpi_y = height_px / (height_mm / 25.4)
        phys_dpi = (dpi_x + dpi_y) / 2.0
        target = phys_dpi / TARGET_LOGICAL_DPI
        # Slightly boost readability on standard 1080p+ panels where 96 DPI feels cramped
        if height_px >= 1000 and target < 1.25:
            target = 1.25
    else:
        # Missing or virtual EDID physical dimensions: infer from pixel resolution
        if height_px >= 2000:
            target = 2.5
        elif height_px >= 1400:
            target = 2.0
        elif height_px >= 1000:
            target = 1.5
        else:
            target = 1.0

    # Pick the closest allowed step without exceeding the highest safe scale
    capped = min(target, allowed[-1])
    best = min(allowed, key=lambda s: (abs(s - capped), -s))
    return best


def detect_screen() -> tuple[int, int, int, int] | None:
    try:
        res = subprocess.run(
            ["xrandr", "--query"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            return parse_xrandr_primary(res.stdout.decode("utf-8", errors="replace"))
    except OSError:
        pass
    return None


def bar_height_for_scale(scale: float) -> int:
    return int(round(BASE_BAR_HEIGHT * scale))


def read_scale(scale_file: Path = SCALE_FILE) -> float:
    try:
        val = float(scale_file.read_text(encoding="utf-8").strip())
        if val in SCALE_STEPS:
            return val
    except (OSError, ValueError):
        pass
    return 1.0


def render_openbox_config(
    scale: float,
    template_path: Path = OPENBOX_TEMPLATE,
    output_path: Path = OPENBOX_RUNTIME,
) -> Path:
    """Write a runtime Openbox config with top margin scaled to match kiosk-bar."""
    bar_h = bar_height_for_scale(scale)
    xml_text = template_path.read_text(encoding="utf-8")
    updated = re.sub(
        r"(<margins>\s*<top>)\d+(</top>)",
        rf"\g<1>{bar_h}\g<2>",
        xml_text,
        count=1,
    )
    output_path.write_text(updated, encoding="utf-8")
    return output_path


def apply_scale(scale: float, *, reconfigure_wm: bool = True) -> dict[str, float | int]:
    """Persist scale in RAM, update Xft.dpi via xrdb, and update Openbox top margin."""
    if scale not in SCALE_STEPS:
        scale = min(SCALE_STEPS, key=lambda s: abs(s - scale))

    dpi = int(round(BASE_DPI * scale))
    bar_h = bar_height_for_scale(scale)

    SCALE_FILE.write_text(f"{scale:.2f}\n", encoding="utf-8")

    xresources = (
        f"Xft.dpi: {dpi}\n"
        "Xft.antialias: 1\n"
        "Xft.hinting: 1\n"
        "Xft.hintstyle: hintslight\n"
        "Xft.rgba: rgb\n"
    ).encode("utf-8")
    try:
        subprocess.run(
            ["xrdb", "-nocpp", "-merge"],
            input=xresources,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except OSError:
        pass

    if OPENBOX_TEMPLATE.exists():
        render_openbox_config(scale)
        if reconfigure_wm:
            try:
                subprocess.run(
                    ["openbox", "--reconfigure"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            except OSError:
                pass

    return {"scale": scale, "dpi": dpi, "bar_height": bar_h}


def cycle_scale(current: float | None = None) -> float:
    """Advance to the next allowed UI scale factor for the active screen."""
    cur = read_scale() if current is None else current
    screen = detect_screen()
    allowed = allowed_scales_for_screen(screen[0], screen[1]) if screen else list(SCALE_STEPS)
    if cur in allowed:
        nxt = allowed[(allowed.index(cur) + 1) % len(allowed)]
    else:
        nxt = allowed[0]
    apply_scale(nxt, reconfigure_wm=True)
    return nxt


def init_display_scale() -> float:
    """Auto-detect and apply optimal HiDPI scale at session startup."""
    screen = detect_screen()
    scale = compute_auto_scale(*screen) if screen else 1.25
    apply_scale(scale, reconfigure_wm=False)
    return scale


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "get"
    if cmd == "init":
        scale = init_display_scale()
        print(f"{scale:.2f}")
        return 0
    if cmd == "apply":
        scale = read_scale()
        apply_scale(scale, reconfigure_wm=True)
        print(f"{scale:.2f}")
        return 0
    if cmd == "get":
        print(f"{read_scale():.2f}")
        return 0
    if cmd == "cycle":
        scale = cycle_scale()
        print(f"{scale:.2f}")
        return 0
    if cmd == "set" and len(argv) >= 3:
        scale = float(argv[2])
        res = apply_scale(scale, reconfigure_wm=True)
        print(f"{res['scale']:.2f}")
        return 0
    print("Usage: display_scale.py [init|apply|get|cycle|set <factor>]", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
