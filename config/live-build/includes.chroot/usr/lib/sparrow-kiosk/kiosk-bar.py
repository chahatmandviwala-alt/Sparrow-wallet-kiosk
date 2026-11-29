#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Minimal Top Status & Power Bar (GTK3)."""

from __future__ import annotations

import glob
import sys
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

sys.path.insert(0, "/usr/lib/sparrow-kiosk")
import vault_client

BAR_HEIGHT = 38

CSS = b"""
window.kiosk-bar {
    background-color: #0b1120;
    border-bottom: 1px solid #1e293b;
    color: #e2e8f0;
    font-family: "DejaVu Sans", sans-serif;
    font-size: 12px;
}
.brand-title {
    font-weight: bold;
    color: #f8fafc;
    letter-spacing: 0.6px;
    padding: 0 8px 0 4px;
}
.pill {
    border-radius: 10px;
    padding: 3px 10px;
    font-weight: bold;
    font-size: 11px;
}
.pill-green {
    background-color: #064e3b;
    color: #6ee7b7;
    border: 1px solid #047857;
}
.pill-amber {
    background-color: #78350f;
    color: #fcd34d;
    border: 1px solid #b45309;
}
.pill-red {
    background-color: #7f1d1d;
    color: #fca5a5;
    border: 1px solid #b91c1c;
}
.pill-slate {
    background-color: #1e293b;
    color: #94a3b8;
    border: 1px solid #334155;
}
.meta-label {
    color: #cbd5e1;
    padding: 0 6px;
    font-size: 11px;
}
button.bar-btn {
    background-image: none;
    background-color: #1e293b;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 2px 10px;
    min-height: 24px;
    font-size: 11px;
    font-weight: bold;
}
button.bar-btn:hover {
    background-color: #334155;
}
button.bar-btn-warn {
    background-color: #7c2d12;
    border-color: #c2410c;
    color: #fed7aa;
}
button.bar-btn-warn:hover {
    background-color: #9a3412;
}
button.bar-btn-danger {
    background-color: #7f1d1d;
    border-color: #b91c1c;
    color: #fecaca;
}
button.bar-btn-danger:hover {
    background-color: #991b1b;
}
"""


def read_battery_text() -> str | None:
    for bat_path in sorted(Path("/sys/class/power_supply").glob("BAT*")):
        cap_file = bat_path / "capacity"
        stat_file = bat_path / "status"
        if cap_file.exists():
            try:
                cap = cap_file.read_text().strip()
                status = stat_file.read_text().strip() if stat_file.exists() else ""
                icon = "+" if status.lower() == "charging" else ""
                return f"BAT {cap}%{icon}"
            except OSError:
                continue
    return None


def has_webcam() -> bool:
    return len(glob.glob("/dev/video*")) > 0


class KioskBar(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="Sparrow Kiosk Bar")
        self.set_wmclass("sparrow-kiosk-bar", "Sparrow-kiosk-bar")
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_keep_above(True)
        self.set_accept_focus(False)
        self.set_type_hint(Gdk.WindowTypeHint.DOCK)
        self.get_style_context().add_class("kiosk-bar")

        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self._apply_geometry()

        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        box.set_margin_start(10)
        box.set_margin_end(10)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        self.add(box)

        # Left side: Brand + Air-Gap status + Vault status
        brand = Gtk.Label(label="SPARROW KIOSK")
        brand.get_style_context().add_class("brand-title")
        box.pack_start(brand, False, False, 0)

        self.airgap_pill = Gtk.Label(label="AIR-GAPPED")
        self.airgap_pill.get_style_context().add_class("pill")
        self.airgap_pill.get_style_context().add_class("pill-green")
        box.pack_start(self.airgap_pill, False, False, 0)

        self.vault_pill = Gtk.Label(label="VAULT LOCKED")
        self.vault_pill.get_style_context().add_class("pill")
        self.vault_pill.get_style_context().add_class("pill-slate")
        box.pack_start(self.vault_pill, False, False, 0)

        # Spacer
        spacer = Gtk.Box()
        box.pack_start(spacer, True, True, 0)

        # Right side: Webcam + Battery + UTC Clock + Controls
        self.cam_label = Gtk.Label(label="NO CAM")
        self.cam_label.get_style_context().add_class("meta-label")
        box.pack_start(self.cam_label, False, False, 0)

        self.bat_label = Gtk.Label(label="")
        self.bat_label.get_style_context().add_class("meta-label")
        box.pack_start(self.bat_label, False, False, 0)

        self.clock_label = Gtk.Label(label="--:-- UTC")
        self.clock_label.get_style_context().add_class("meta-label")
        box.pack_start(self.clock_label, False, False, 0)

        self.lock_btn = Gtk.Button(label="Lock Vault")
        self.lock_btn.get_style_context().add_class("bar-btn")
        self.lock_btn.get_style_context().add_class("bar-btn-warn")
        self.lock_btn.connect("clicked", self.on_lock_clicked)
        box.pack_start(self.lock_btn, False, False, 0)

        self.reboot_btn = Gtk.Button(label="Reboot")
        self.reboot_btn.get_style_context().add_class("bar-btn")
        self.reboot_btn.connect("clicked", self.on_reboot_clicked)
        box.pack_start(self.reboot_btn, False, False, 0)

        self.shutdown_btn = Gtk.Button(label="Shutdown")
        self.shutdown_btn.get_style_context().add_class("bar-btn")
        self.shutdown_btn.get_style_context().add_class("bar-btn-danger")
        self.shutdown_btn.connect("clicked", self.on_shutdown_clicked)
        box.pack_start(self.shutdown_btn, False, False, 0)

        self.connect("realize", self._on_realize)
        self.connect("delete-event", lambda *_: True)  # Prevent closing the top bar

        self._poll_status()
        GLib.timeout_add_seconds(2, self._poll_status)

    def _apply_geometry(self) -> None:
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        geom = monitor.get_geometry()
        self.move(geom.x, geom.y)
        self.set_size_request(geom.width, BAR_HEIGHT)
        self.resize(geom.width, BAR_HEIGHT)
        self._bar_width = geom.width
        self._bar_x = geom.x

    def _on_realize(self, _widget: Gtk.Widget) -> None:
        gdk_win = self.get_window()
        if gdk_win is None:
            return
        # Reserve top screen space via EWMH _NET_WM_STRUT_PARTIAL
        Gdk.property_change(
            gdk_win,
            Gdk.Atom.intern("_NET_WM_STRUT_PARTIAL", False),
            Gdk.Atom.intern("CARDINAL", False),
            32,
            Gdk.PropMode.REPLACE,
            [0, 0, BAR_HEIGHT, 0, 0, 0, 0, 0, self._bar_x, self._bar_x + self._bar_width - 1, 0, 0],
        )
        Gdk.property_change(
            gdk_win,
            Gdk.Atom.intern("_NET_WM_STRUT", False),
            Gdk.Atom.intern("CARDINAL", False),
            32,
            Gdk.PropMode.REPLACE,
            [0, 0, BAR_HEIGHT, 0],
        )

    def _set_pill_class(self, widget: Gtk.Widget, cls: str) -> None:
        ctx = widget.get_style_context()
        for c in ("pill-green", "pill-amber", "pill-red", "pill-slate"):
            ctx.remove_class(c)
        ctx.add_class(cls)

    def _poll_status(self) -> bool:
        self.clock_label.set_text(time.strftime("%H:%M UTC", time.gmtime()))

        bat = read_battery_text()
        if bat:
            self.bat_label.set_text(bat)
            self.bat_label.show()
        else:
            self.bat_label.hide()

        self.cam_label.set_text("QR CAM READY" if has_webcam() else "NO CAM")

        def worker() -> None:
            resp = vault_client.request({"cmd": "status"}, timeout=5.0)
            GLib.idle_add(self._apply_status, resp)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def _apply_status(self, resp: dict) -> bool:
        if not resp.get("ok"):
            self.vault_pill.set_text("VAULT DAEMON OFFLINE")
            self._set_pill_class(self.vault_pill, "pill-red")
            self.lock_btn.set_sensitive(False)
            return False

        if resp.get("airgap_ok", False):
            self.airgap_pill.set_text("AIR-GAPPED · OFFLINE")
            self._set_pill_class(self.airgap_pill, "pill-green")
        else:
            self.airgap_pill.set_text("WARNING: RADIO/NET DETECTED")
            self._set_pill_class(self.airgap_pill, "pill-red")

        state = resp.get("vault_state", "unknown")
        if state == "unlocked":
            self.vault_pill.set_text("VAULT UNLOCKED (LUKS2) · /home/kiosk/wallet")
            self._set_pill_class(self.vault_pill, "pill-green")
            self.lock_btn.set_sensitive(True)
            self.lock_btn.set_label("Lock Vault")
        elif state == "ephemeral":
            self.vault_pill.set_text("EPHEMERAL RAM MODE · Wallets NOT Saved")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(True)
            self.lock_btn.set_label("End Session")
        elif state == "locked":
            self.vault_pill.set_text("VAULT LOCKED (LUKS2)")
            self._set_pill_class(self.vault_pill, "pill-slate")
            self.lock_btn.set_sensitive(False)
        else:
            self.vault_pill.set_text("VAULT UNINITIALIZED")
            self._set_pill_class(self.vault_pill, "pill-slate")
            self.lock_btn.set_sensitive(False)
        return False

    def _confirm(self, title: str, message: str, action_label: str) -> bool:
        dialog = Gtk.MessageDialog(
            transient_for=None,
            flags=Gtk.DialogFlags.MODAL,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=title,
        )
        dialog.format_secondary_text(message)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button(action_label, Gtk.ResponseType.OK)
        dialog.set_position(Gtk.WindowPosition.CENTER)
        resp = dialog.run()
        dialog.destroy()
        return resp == Gtk.ResponseType.OK

    def _run_vault_cmd(self, cmd: str) -> None:
        def worker() -> None:
            vault_client.request({"cmd": cmd}, timeout=30.0)
            GLib.idle_add(self._poll_status)

        threading.Thread(target=worker, daemon=True).start()

    def on_lock_clicked(self, _btn: Gtk.Button) -> None:
        if self._confirm(
            "Lock Wallet Vault?",
            "Sparrow Wallet will close cleanly, /home/kiosk/wallet will be unmounted, "
            "and LUKS2 encryption keys will be wiped from RAM.",
            "Lock Vault",
        ):
            self._run_vault_cmd("lock")

    def on_reboot_clicked(self, _btn: Gtk.Button) -> None:
        if self._confirm(
            "Reboot Kiosk?",
            "Sparrow Wallet will close cleanly and the encrypted wallet vault will be locked before rebooting.",
            "Reboot",
        ):
            self._run_vault_cmd("reboot")

    def on_shutdown_clicked(self, _btn: Gtk.Button) -> None:
        if self._confirm(
            "Shut Down Kiosk?",
            "Sparrow Wallet will close cleanly, /home/kiosk/wallet will be unmounted, "
            "and all keys will be cleared from memory before powering off.",
            "Shut Down",
        ):
            self._run_vault_cmd("poweroff")


def main() -> int:
    win = KioskBar()
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
