#!/usr/bin/env python3
"""Unit tests for automatic HiDPI detection and live display scaling."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DISPLAY_SCALE_PATH = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/display_scale.py"
)
OPENBOX_RC_PATH = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/openbox-rc.xml"
)

spec = importlib.util.spec_from_file_location("display_scale", DISPLAY_SCALE_PATH)
assert spec and spec.loader
ds = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ds
spec.loader.exec_module(ds)


class TestDisplayScale(unittest.TestCase):
    def test_parse_xrandr_primary_laptop_panel(self) -> None:
        sample = """Screen 0: minimum 320 x 200, current 1920 x 1080, maximum 16384 x 16384
eDP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis) 309mm x 174mm
   1920x1080     60.00*+
HDMI-1 disconnected (normal left inverted right x axis y axis)
"""
        self.assertEqual(ds.parse_xrandr_primary(sample), (1920, 1080, 309, 174))

    def test_parse_xrandr_virtual_without_mm(self) -> None:
        sample = """Screen 0: minimum 1 x 1, current 1280 x 720, maximum 8192 x 8192
screen connected 1280x720+0+0 0mm x 0mm
"""
        self.assertEqual(ds.parse_xrandr_primary(sample), (1280, 720, 0, 0))

    def test_compute_auto_scale_real_laptop_panels(self) -> None:
        # 13.3" & 14" 1920x1080 laptops (158-166 DPI) -> 1.5x (1280x720 logical)
        self.assertEqual(ds.compute_auto_scale(1920, 1080, 293, 165), 1.5)
        self.assertEqual(ds.compute_auto_scale(1920, 1080, 309, 174), 1.5)
        # 15.6" 1920x1080 laptop (~141 DPI) -> 1.25x (1536x864 logical)
        self.assertEqual(ds.compute_auto_scale(1920, 1080, 344, 194), 1.25)
        # 14" 2560x1600 laptop (~215 DPI) -> 2.0x (1280x800 logical)
        self.assertEqual(ds.compute_auto_scale(2560, 1600, 302, 189), 2.0)
        # 14" 2880x1800 laptop (~242 DPI) -> 2.25x (1280x800 logical)
        self.assertEqual(ds.compute_auto_scale(2880, 1800, 302, 189), 2.25)
        # 15.6" 3840x2160 4K laptop (~282 DPI) -> 2.5x (1536x864 logical)
        self.assertEqual(ds.compute_auto_scale(3840, 2160, 344, 194), 2.5)
        # 14" 1366x768 laptop (~112 DPI) -> 1.0x (1366x768 logical)
        self.assertEqual(ds.compute_auto_scale(1366, 768, 310, 174), 1.0)
        # 24" 1920x1080 desktop monitor (~92 DPI) -> comfortably boosted to 1.25x
        self.assertEqual(ds.compute_auto_scale(1920, 1080, 527, 296), 1.25)

    def test_compute_auto_scale_missing_edid_fallback(self) -> None:
        self.assertEqual(ds.compute_auto_scale(1280, 720, 0, 0), 1.0)
        self.assertEqual(ds.compute_auto_scale(1920, 1080, 0, 0), 1.5)
        self.assertEqual(ds.compute_auto_scale(2560, 1440, 0, 0), 2.0)
        self.assertEqual(ds.compute_auto_scale(3840, 2160, 0, 0), 2.5)

    def test_allowed_scales_never_overflows_small_screens(self) -> None:
        self.assertEqual(ds.allowed_scales_for_screen(1280, 720), [1.0, 1.25])
        self.assertEqual(ds.allowed_scales_for_screen(1920, 1080), [1.0, 1.25, 1.5, 1.75, 2.0])
        self.assertEqual(ds.allowed_scales_for_screen(800, 600), [1.0])

    def test_render_openbox_config_updates_top_margin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rc.xml"
            ds.render_openbox_config(1.5, template_path=OPENBOX_RC_PATH, output_path=out)
            text = out.read_text(encoding="utf-8")
            self.assertIn("<top>66</top>", text)

    def test_hidpi_session_wiring(self) -> None:
        # Ensure xrdb never requires cpp on minimal Debian live image
        ds_src = DISPLAY_SCALE_PATH.read_text(encoding="utf-8")
        self.assertIn('["xrdb", "-nocpp", "-merge"]', ds_src)

        # Ensure Xorg does not wipe root-window Xft.dpi before clients connect
        login_shell = (
            REPO_ROOT
            / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/kiosk-login-shell"
        ).read_text(encoding="utf-8")
        self.assertIn("-noreset", login_shell)

        # Ensure Sparrow JavaFX receives the active UI scale
        launcher = (
            REPO_ROOT
            / "config/live-build/includes.chroot/usr/bin/sparrow-kiosk-launch"
        ).read_text(encoding="utf-8")
        self.assertIn("-Dglass.gtk.uiScale=", launcher)


if __name__ == "__main__":
    unittest.main()
