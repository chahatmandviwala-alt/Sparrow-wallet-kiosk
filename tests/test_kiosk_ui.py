#!/usr/bin/env python3
"""Regression tests for Openbox kiosk config and GTK3 UI scripts."""

from __future__ import annotations

import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OPENBOX_RC = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/openbox-rc.xml"
)
KIOSK_BAR = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/kiosk-bar.py"
)
TOUCHPAD_CONF = (
    REPO_ROOT
    / "config/live-build/includes.chroot/etc/X11/xorg.conf.d/20-touchpad.conf"
)


class TestKioskUiConfig(unittest.TestCase):
    def test_openbox_never_grabs_unmodified_mouse_clicks_on_frame(self) -> None:
        """Regression test: binding plain Left/Middle/Right in context='Frame' causes
        Openbox to grab and swallow all clicks before they reach GTK3 or Sparrow."""
        tree = ET.parse(OPENBOX_RC)
        root = tree.getroot()
        ns = {"ob": "http://openbox.org/3.4/rc"}

        for ctx in root.findall(".//ob:mouse/ob:context", ns):
            names = ctx.attrib.get("name", "").split()
            if "Frame" in names:
                for bind in ctx.findall("ob:mousebind", ns):
                    btn = bind.attrib.get("button", "")
                    self.assertNotIn(
                        btn,
                        {"Left", "Middle", "Right"},
                        f"Unmodified mousebind button={btn!r} in Frame swallows all client clicks!",
                    )

    def test_openbox_has_no_root_desktop_menu_or_terminal_shortcuts(self) -> None:
        tree = ET.parse(OPENBOX_RC)
        root = tree.getroot()
        ns = {"ob": "http://openbox.org/3.4/rc"}

        # Ensure no Execute actions exist in keyboard or mouse bindings
        for action in root.findall(".//ob:action", ns):
            self.assertNotEqual(action.attrib.get("name"), "Execute")
            self.assertNotEqual(action.attrib.get("name"), "ShowMenu")

    def test_kiosk_bar_does_not_call_missing_gdk_property_change(self) -> None:
        src = KIOSK_BAR.read_text(encoding="utf-8")
        self.assertNotIn("Gdk.property_change", src)

    def test_touchpad_tapping_config_present(self) -> None:
        src = TOUCHPAD_CONF.read_text(encoding="utf-8")
        self.assertIn('Option "Tapping" "on"', src)


if __name__ == "__main__":
    unittest.main()
