#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Minimal Top Status, Scale & Power Bar (GTK3)."""

from __future__ import annotations

import glob
import os
import signal
import sys
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

sys.path.insert(0, "/usr/lib/sparrow-kiosk")
import display_scale
import vault_client

VAULT_UI_PID_FILE = Path("/tmp/sparrow-vault-ui.pid")
SPARROW_RELAUNCH_FLAG = Path("/tmp/sparrow-relaunch")


def build_css(scale: float) -> bytes:
    pad_v = max(2, int(round(2 * scale)))
    pad_h = max(7, int(round(8 * scale)))
    btn_h = max(18, int(round(18 * scale)))
    radius = max(5, int(round(6 * scale)))
    pill_radius = max(10, int(round(11 * scale)))
    return f"""
window.kiosk-bar {{
    background-color: #0b1120;
    border-bottom: 1px solid #1e293b;
    color: #e2e8f0;
    font-family: "DejaVu Sans", sans-serif;
    font-size: 9.5pt;
}}
.brand-title {{
    font-weight: bold;
    color: #f8fafc;
    letter-spacing: 0.4px;
    padding: 0 4px 0 2px;
    font-size: 10pt;
}}
.pill {{
    border-radius: {pill_radius}px;
    padding: {pad_v}px {pad_h}px;
    font-weight: bold;
    font-size: 9pt;
}}
.pill-green {{
    background-color: #064e3b;
    color: #6ee7b7;
    border: 1px solid #047857;
}}
.pill-amber {{
    background-color: #78350f;
    color: #fcd34d;
    border: 1px solid #b45309;
}}
.pill-red {{
    background-color: #7f1d1d;
    color: #fca5a5;
    border: 1px solid #b91c1c;
}}
.pill-slate {{
    background-color: #1e293b;
    color: #94a3b8;
    border: 1px solid #334155;
}}
.meta-label {{
    color: #cbd5e1;
    padding: 0 4px;
    font-size: 9pt;
}}
button.bar-btn {{
    background-image: none;
    background-color: #1e293b;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: {radius}px;
    padding: {pad_v}px {pad_h}px;
    min-height: {btn_h}px;
    font-size: 9pt;
    font-weight: bold;
}}
button.bar-btn:hover {{
    background-color: #334155;
}}
button.bar-btn-warn {{
    background-color: #7c2d12;
    border-color: #c2410c;
    color: #fed7aa;
}}
button.bar-btn-warn:hover {{
    background-color: #9a3412;
}}
button.bar-btn-danger {{
    background-color: #7f1d1d;
    border-color: #b91c1c;
    color: #fecaca;
}}
button.bar-btn-danger:hover {{
    background-color: #991b1b;
}}
""".encode("utf-8")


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


def find_running_sparrow_pids() -> list[int]:
    """Find Sparrow Wallet JVM processes owned by the current user."""
    my_uid = os.getuid()
    pids: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != my_uid:
                continue
            cmdline = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace")
            if "sparrowwallet" in cmdline.lower() or "com.sparrowwallet" in cmdline:
                pids.append(int(entry.name))
        except OSError:
            continue
    return pids


class KioskBar(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="Sparrow Kiosk Bar")
        self.scale = display_scale.read_scale()
        self.bar_height = display_scale.bar_height_for_scale(self.scale)

        self.set_wmclass("sparrow-kiosk-bar", "Sparrow-kiosk-bar")
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_keep_above(True)
        self.set_accept_focus(False)
        self.set_type_hint(Gdk.WindowTypeHint.DOCK)
        self.get_style_context().add_class("kiosk-bar")

        provider = Gtk.CssProvider()
        provider.load_from_data(build_css(self.scale))
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self._apply_geometry()

        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=max(6, int(round(8 * self.scale))))
        margin_h = max(8, int(round(10 * self.scale)))
        margin_v = max(3, int(round(4 * self.scale)))
        box.set_margin_start(margin_h)
        box.set_margin_end(margin_h)
        box.set_margin_top(margin_v)
        box.set_margin_bottom(margin_v)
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

        # Right side: Webcam + Battery + UTC Clock + Scale + Controls
        self.cam_label = Gtk.Label(label="NO CAM")
        self.cam_label.get_style_context().add_class("meta-label")
        box.pack_start(self.cam_label, False, False, 0)

        self.bat_label = Gtk.Label(label="")
        self.bat_label.get_style_context().add_class("meta-label")
        box.pack_start(self.bat_label, False, False, 0)

        self.clock_label = Gtk.Label(label="--:-- UTC")
        self.clock_label.get_style_context().add_class("meta-label")
        box.pack_start(self.clock_label, False, False, 0)

        self.scale_btn = Gtk.Button(label=f"{int(round(self.scale * 100))}%")
        self.scale_btn.set_tooltip_text("Click to cycle display scaling")
        self.scale_btn.get_style_context().add_class("bar-btn")
        self.scale_btn.connect("clicked", self.on_scale_clicked)
        box.pack_start(self.scale_btn, False, False, 0)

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

        self._poll_in_flight = False
        self._dialog_open = False

        self.connect("realize", self._on_realize)
        self.connect("delete-event", lambda *_: True)  # Prevent closing the top bar

        self._poll_status()
        GLib.timeout_add_seconds(2, self._poll_status)

    def _apply_geometry(self) -> None:
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        geom = monitor.get_geometry()
        self.move(geom.x, geom.y)
        self.set_size_request(geom.width, self.bar_height)
        self.resize(geom.width, self.bar_height)
        self._bar_width = geom.width
        self._bar_x = geom.x

    def _on_realize(self, _widget: Gtk.Widget) -> None:
        # Top viewport margin is reserved natively by runtime Openbox config (<margins><top>).
        self.move(self._bar_x, 0)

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

        self.cam_label.set_text("QR CAM" if has_webcam() else "NO CAM")

        if self._poll_in_flight:
            return True
        self._poll_in_flight = True

        def worker() -> None:
            resp = vault_client.request({"cmd": "status"}, timeout=8.0)
            GLib.idle_add(self._apply_status, resp)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def _apply_status(self, resp: dict) -> bool:
        self._poll_in_flight = False

        if not resp.get("ok"):
            self.vault_pill.set_text("VAULT OFFLINE")
            self.vault_pill.set_tooltip_text(resp.get("error", "sparrow-vaultd daemon is not responding"))
            self._set_pill_class(self.vault_pill, "pill-red")
            self.lock_btn.set_sensitive(False)
            return False

        if resp.get("airgap_ok", False):
            self.airgap_pill.set_text("AIR-GAPPED")
            self.airgap_pill.set_tooltip_text("Offline: 0 network interfaces, 0 Bluetooth adapters")
            self._set_pill_class(self.airgap_pill, "pill-green")
        else:
            self.airgap_pill.set_text("NET/BT DETECTED")
            self.airgap_pill.set_tooltip_text("Warning: unexpected network or Bluetooth device detected")
            self._set_pill_class(self.airgap_pill, "pill-red")

        state = resp.get("vault_state", "unknown")
        if state == "unlocked":
            self.vault_pill.set_text("VAULT UNLOCKED (LUKS2)")
            self.vault_pill.set_tooltip_text("Encrypted persistence active at /home/kiosk/wallet")
            self._set_pill_class(self.vault_pill, "pill-green")
            self.lock_btn.set_sensitive(True)
            self.lock_btn.set_label("Lock Vault")
        elif state == "ephemeral":
            self.vault_pill.set_text("RAM-ONLY · NOT SAVED")
            self.vault_pill.set_tooltip_text("Ephemeral tmpfs session at /home/kiosk/wallet")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(True)
            self.lock_btn.set_label("End Session")
        elif state == "locking":
            self.vault_pill.set_text("LOCKING VAULT...")
            self.vault_pill.set_tooltip_text("Flushing buffers, unmounting /home/kiosk/wallet, and wiping keys")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(False)
        elif state in ("unlocking", "initializing"):
            self.vault_pill.set_text("UNLOCKING..." if state == "unlocking" else "CREATING VAULT...")
            self.vault_pill.set_tooltip_text("Vault operation in progress")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(False)
        elif state in ("powering_off", "rebooting"):
            self.vault_pill.set_text("SHUTTING DOWN..." if state == "powering_off" else "REBOOTING...")
            self.vault_pill.set_tooltip_text("Vault locked; system power action in progress")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(False)
            self.reboot_btn.set_sensitive(False)
            self.shutdown_btn.set_sensitive(False)
        elif state == "locked":
            self.vault_pill.set_text("VAULT LOCKED")
            self.vault_pill.set_tooltip_text("LUKS2 partition locked")
            self._set_pill_class(self.vault_pill, "pill-slate")
            self.lock_btn.set_sensitive(False)
        else:
            self.vault_pill.set_text("VAULT SETUP")
            self.vault_pill.set_tooltip_text("Encrypted wallet partition not yet initialized")
            self._set_pill_class(self.vault_pill, "pill-slate")
            self.lock_btn.set_sensitive(False)
        return False

    def _confirm(self, title: str, message: str, action_label: str, *, danger: bool = True) -> bool:
        if self._dialog_open:
            return False
        self._dialog_open = True
        dialog = Gtk.MessageDialog(
            transient_for=None,
            modal=True,
            message_type=Gtk.MessageType.WARNING if danger else Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.NONE,
            text=title,
        )
        try:
            dialog.set_title(title)
            dialog.set_keep_above(True)
            dialog.format_secondary_text(message)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            ok_btn = dialog.add_button(action_label, Gtk.ResponseType.OK)
            if danger:
                ok_btn.get_style_context().add_class("bar-btn-danger")
            dialog.set_position(Gtk.WindowPosition.CENTER)
            dialog.present()
            resp = dialog.run()
            return resp == Gtk.ResponseType.OK
        finally:
            dialog.destroy()
            self._dialog_open = False

    def _show_error(self, title: str, message: str) -> bool:
        if self._dialog_open:
            return False
        self._dialog_open = True
        dialog = Gtk.MessageDialog(
            transient_for=None,
            modal=True,
            message_type=Gtk.MessageType.ERROR,
            buttons=Gtk.ButtonsType.OK,
            text=title,
        )
        try:
            dialog.set_title(title)
            dialog.set_keep_above(True)
            dialog.format_secondary_text(message)
            dialog.set_position(Gtk.WindowPosition.CENTER)
            dialog.present()
            dialog.run()
        finally:
            dialog.destroy()
            self._dialog_open = False
        return False

    def on_scale_clicked(self, _btn: Gtk.Button) -> None:
        new_scale = display_scale.cycle_scale(self.scale)
        pct = int(round(new_scale * 100))

        # Signal vault-ui.py (if currently open) to redraw immediately at the new DPI
        if VAULT_UI_PID_FILE.exists():
            try:
                pid = int(VAULT_UI_PID_FILE.read_text(encoding="utf-8").strip())
                os.kill(pid, signal.SIGUSR1)
            except (OSError, ValueError):
                pass

        # If Sparrow Wallet is already running, offer an instant reload at the new scale
        sparrow_pids = find_running_sparrow_pids()
        if sparrow_pids:
            if self._confirm(
                f"Display Scale Set to {pct}%",
                "Reload Sparrow Wallet now to apply the new display scale? Your encrypted vault will stay unlocked.",
                "Reload Sparrow",
                danger=False,
            ):
                SPARROW_RELAUNCH_FLAG.write_text("1\n", encoding="utf-8")
                for pid in sparrow_pids:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass

        # Re-exec kiosk-bar in place (preserving PID) so GTK3 picks up the updated Xft.dpi and bar height
        os.execv(sys.executable, [sys.executable, "/usr/lib/sparrow-kiosk/kiosk-bar.py"])

    def _run_vault_cmd(self, cmd: str) -> None:
        if cmd == "lock":
            self.vault_pill.set_text("LOCKING VAULT...")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(False)
        elif cmd in ("reboot", "poweroff"):
            self.vault_pill.set_text("REBOOTING..." if cmd == "reboot" else "SHUTTING DOWN...")
            self._set_pill_class(self.vault_pill, "pill-amber")
            self.lock_btn.set_sensitive(False)
            self.reboot_btn.set_sensitive(False)
            self.shutdown_btn.set_sensitive(False)

        def worker() -> None:
            resp = vault_client.request({"cmd": cmd}, timeout=60.0)

            def done() -> bool:
                if not resp.get("ok"):
                    self.reboot_btn.set_sensitive(True)
                    self.shutdown_btn.set_sensitive(True)
                    self._show_error(
                        f"Vault Command Failed ({cmd})",
                        resp.get("error", "Unknown error communicating with vault service."),
                    )
                self._poll_status()
                return False

            GLib.idle_add(done)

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
