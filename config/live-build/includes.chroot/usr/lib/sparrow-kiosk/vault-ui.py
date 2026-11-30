#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Fullscreen LUKS2 Vault Unlock & First-Boot Initializer UI.

Exit codes consumed by sparrow-kiosk-session.sh:
  0  -> Wallet directory is mounted (LUKS2 unlocked or ephemeral tmpfs) — launch Sparrow
  10 -> Vault locked — re-display unlock screen
  15 -> Display scale changed live (SIGUSR1) — redraw UI immediately at updated DPI
  20 -> Power action triggered (shutdown/reboot)
"""

from __future__ import annotations

import os
import signal
import sys
import threading
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

sys.path.insert(0, "/usr/lib/sparrow-kiosk")
import display_scale
import vault_client

MIN_PASSPHRASE_LEN = 12
PID_FILE = Path("/tmp/sparrow-vault-ui.pid")


def build_css(scale: float) -> bytes:
    card_pad_v = int(round(26 * scale))
    card_pad_h = int(round(32 * scale))
    info_pad_v = int(round(12 * scale))
    info_pad_h = int(round(14 * scale))
    entry_pad_v = int(round(8 * scale))
    entry_pad_h = int(round(12 * scale))
    btn_pad_v = int(round(10 * scale))
    btn_pad_h = int(round(18 * scale))
    radius = int(round(12 * scale))
    sm_radius = int(round(6 * scale))
    return f"""
window.vault-screen {{
    background-color: #0b1120;
    color: #e2e8f0;
    font-family: "DejaVu Sans", sans-serif;
    font-size: 11pt;
}}
scrolledwindow, viewport {{
    background-color: transparent;
}}
.vault-card {{
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: {radius}px;
    padding: {card_pad_v}px {card_pad_h}px;
}}
.card-title {{
    font-size: 18pt;
    font-weight: bold;
    color: #f8fafc;
}}
.card-subtitle {{
    font-size: 10.5pt;
    color: #94a3b8;
}}
.section-label {{
    font-size: 10pt;
    font-weight: bold;
    color: #cbd5e1;
}}
.info-box {{
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: {sm_radius}px;
    padding: {info_pad_v}px {info_pad_h}px;
    color: #cbd5e1;
    font-size: 10pt;
}}
.error-label {{
    color: #fca5a5;
    font-weight: bold;
    font-size: 10pt;
}}
.status-label {{
    color: #93c5fd;
    font-size: 10pt;
}}
entry {{
    background-color: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: {sm_radius}px;
    padding: {entry_pad_v}px {entry_pad_h}px;
    font-size: 11.5pt;
    caret-color: #38bdf8;
}}
entry:focus {{
    border-color: #38bdf8;
}}
button.primary-btn {{
    background-image: none;
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #3b82f6;
    border-radius: {sm_radius}px;
    padding: {btn_pad_v}px {btn_pad_h}px;
    font-weight: bold;
    font-size: 11pt;
}}
button.primary-btn:hover {{
    background-color: #1d4ed8;
}}
button.secondary-btn {{
    background-image: none;
    background-color: #1e293b;
    color: #cbd5e1;
    border: 1px solid #334155;
    border-radius: {sm_radius}px;
    padding: {btn_pad_v}px {btn_pad_h}px;
    font-size: 10.5pt;
}}
button.secondary-btn:hover {{
    background-color: #334155;
}}
button.danger-btn {{
    background-image: none;
    background-color: #7f1d1d;
    color: #fecaca;
    border: 1px solid #b91c1c;
    border-radius: {sm_radius}px;
    padding: {btn_pad_v}px {btn_pad_h}px;
    font-weight: bold;
    font-size: 10.5pt;
}}
button.danger-btn:hover {{
    background-color: #991b1b;
}}
""".encode("utf-8")


class VaultWindow(Gtk.Window):
    def __init__(self, post_exit: bool = False) -> None:
        super().__init__(title="Sparrow Wallet Kiosk — Vault")
        self.scale = display_scale.read_scale()

        self.set_wmclass("sparrow-kiosk-vault", "Sparrow-kiosk-vault")
        self.set_decorated(False)
        self.get_style_context().add_class("vault-screen")
        self.post_exit = post_exit
        self.exit_code = 10
        self.busy = False
        self._refresh_in_flight = False
        self._poll_timer_id: int | None = None
        self._view_gen = 0
        self._current_view_state: str | None = None

        provider = Gtk.CssProvider()
        provider.load_from_data(build_css(self.scale))
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self.connect("delete-event", lambda *_: True)

        # Compute responsive card width proportional to display scale without overflowing
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        mon_w = monitor.get_geometry().width
        card_w = min(int(round(560 * self.scale)), max(420, mon_w - 80))

        # Scrollable centering container prevents vertical clipping at high UI scales
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_shadow_type(Gtk.ShadowType.NONE)
        self.add(scroller)

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        outer.set_halign(Gtk.Align.CENTER)
        outer.set_valign(Gtk.Align.CENTER)
        outer.set_margin_top(int(round(16 * self.scale)))
        outer.set_margin_bottom(int(round(16 * self.scale)))
        scroller.add(outer)

        self.card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=int(round(13 * self.scale)))
        self.card.set_size_request(card_w, -1)
        self.card.get_style_context().add_class("vault-card")
        outer.pack_start(self.card, False, False, 0)

        self.refresh_state(show_loading=True)

    def _clear_card(self) -> None:
        for child in self.card.get_children():
            self.card.remove(child)

    def _cancel_poll_timer(self) -> None:
        if self._poll_timer_id is not None:
            GLib.source_remove(self._poll_timer_id)
            self._poll_timer_id = None

    def _schedule_refresh(self, delay_ms: int, *, show_loading: bool = False) -> None:
        self._cancel_poll_timer()

        def _fire() -> bool:
            self._poll_timer_id = None
            self.refresh_state(show_loading=show_loading)
            return False

        self._poll_timer_id = GLib.timeout_add(delay_ms, _fire)

    def _add_header(self, title: str, subtitle: str) -> None:
        t = Gtk.Label(label=title)
        t.set_xalign(0)
        t.get_style_context().add_class("card-title")
        self.card.pack_start(t, False, False, 0)

        s = Gtk.Label(label=subtitle)
        s.set_xalign(0)
        s.set_line_wrap(True)
        s.set_max_width_chars(58)
        s.get_style_context().add_class("card-subtitle")
        self.card.pack_start(s, False, False, 0)

    def _add_feedback_widgets(self) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.spinner = Gtk.Spinner()
        self.status_lbl = Gtk.Label(label="")
        self.status_lbl.set_xalign(0)
        self.status_lbl.set_line_wrap(True)
        self.status_lbl.set_max_width_chars(58)
        self.status_lbl.get_style_context().add_class("status-label")
        row.pack_start(self.spinner, False, False, 0)
        row.pack_start(self.status_lbl, True, True, 0)
        self.card.pack_start(row, False, False, 0)

        self.error_lbl = Gtk.Label(label="")
        self.error_lbl.set_xalign(0)
        self.error_lbl.set_line_wrap(True)
        self.error_lbl.set_max_width_chars(58)
        self.error_lbl.get_style_context().add_class("error-label")
        self.card.pack_start(self.error_lbl, False, False, 0)

    def _set_busy(self, busy: bool, msg: str = "") -> None:
        self.busy = busy
        self.status_lbl.set_text(msg)
        if busy:
            self.error_lbl.set_text("")
            self.spinner.start()
        else:
            self.spinner.stop()
        for child in self.card.get_children():
            if isinstance(child, (Gtk.Button, Gtk.Entry, Gtk.Box)):
                child.set_sensitive(not busy)

    def _build_transition_view(self, state: str) -> None:
        copy = {
            "loading": (
                "Connecting to Vault Service",
                "Checking encrypted wallet vault status...",
                "Please wait...",
            ),
            "locking": (
                "Locking Encrypted Wallet Vault",
                "Closing Sparrow Wallet, flushing buffers, unmounting /home/kiosk/wallet, "
                "and wiping LUKS2 encryption keys from RAM.",
                "Locking vault...",
            ),
            "unlocking": (
                "Unlocking Encrypted Wallet Vault",
                "Decrypting LUKS2 volume and mounting /home/kiosk/wallet...",
                "Unlocking vault...",
            ),
            "initializing": (
                "Initializing Encrypted Wallet Vault",
                "Formatting LUKS2 partition on the boot USB drive...",
                "Initializing vault...",
            ),
            "powering_off": (
                "Shutting Down Kiosk",
                "Encrypted wallet vault locked and RAM caches cleared.",
                "Powering off...",
            ),
            "rebooting": (
                "Rebooting Kiosk",
                "Encrypted wallet vault locked and RAM caches cleared.",
                "Rebooting...",
            ),
        }
        title, subtitle, status_text = copy.get(
            state, ("Vault Operation in Progress", "Please wait for the vault service to finish.", "Working...")
        )
        self._add_header(title, subtitle)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        sp = Gtk.Spinner()
        sp.start()
        lbl = Gtk.Label(label=status_text)
        lbl.set_xalign(0)
        lbl.get_style_context().add_class("status-label")
        row.pack_start(sp, False, False, 0)
        row.pack_start(lbl, True, True, 0)
        self.card.pack_start(row, False, False, 0)

    def refresh_state(self, *, show_loading: bool = True) -> None:
        if self._refresh_in_flight:
            return
        self._cancel_poll_timer()
        self._refresh_in_flight = True
        self._view_gen += 1
        gen = self._view_gen

        if show_loading:
            self._current_view_state = "loading"
            self._clear_card()
            self._build_transition_view("loading")
            self.card.show_all()

        def worker() -> None:
            resp = vault_client.request({"cmd": "status"}, timeout=15.0)
            GLib.idle_add(self._on_status_loaded, gen, resp)

        threading.Thread(target=worker, daemon=True).start()

    def _on_status_loaded(self, gen: int, resp: dict[str, Any]) -> bool:
        self._refresh_in_flight = False
        if gen != self._view_gen:
            return False

        if not resp.get("ok"):
            self._current_view_state = "error"
            self._clear_card()
            self._add_header("Vault Service Unavailable", resp.get("error", "Cannot reach sparrow-vaultd."))
            hint = Gtk.Label(label="Retrying automatically every 2 seconds...")
            hint.set_xalign(0)
            hint.get_style_context().add_class("status-label")
            self.card.pack_start(hint, False, False, 0)
            retry_btn = Gtk.Button(label="Retry Now")
            retry_btn.get_style_context().add_class("primary-btn")
            retry_btn.connect("clicked", lambda *_: self.refresh_state(show_loading=True))
            self.card.pack_start(retry_btn, False, False, 0)
            self.card.show_all()
            self._schedule_refresh(2000, show_loading=False)
            return False

        state = resp.get("vault_state")

        if state in ("locking", "unlocking", "initializing", "powering_off", "rebooting"):
            if self._current_view_state != state:
                self._current_view_state = state
                self._clear_card()
                self._build_transition_view(state)
                self.card.show_all()
            self._schedule_refresh(400, show_loading=False)
            return False

        self._current_view_state = state
        self._clear_card()

        if self.post_exit and state in ("unlocked", "ephemeral"):
            self._build_post_exit_view(resp)
        elif state in ("unlocked", "ephemeral"):
            self.exit_code = 0
            GLib.idle_add(Gtk.main_quit)
            return False
        elif state == "locked":
            self._build_unlock_view(resp)
        elif state == "uninitialized":
            self._build_init_view(resp)
        else:
            self._build_unavailable_view(resp)

        self.card.show_all()
        return False

    def _build_unlock_view(self, status: dict[str, Any]) -> None:
        part = status.get("vault_partition", "USB")
        self._add_header(
            "Unlock Encrypted Wallet Vault",
            "Enter your LUKS2 passphrase to decrypt and mount /home/kiosk/wallet exclusively.",
        )

        info = Gtk.Label(
            label=f"Boot USB Vault: {part}  ·  LUKS2 (AES-256-XTS + Argon2id)\n"
            f"Mount Target:   /home/kiosk/wallet (noexec, nosuid, nodev)\n"
            f"System State:   Read-only live OS in RAM · Air-gapped offline"
        )
        info.set_xalign(0)
        info.get_style_context().add_class("info-box")
        self.card.pack_start(info, False, False, 0)

        lbl = Gtk.Label(label="Vault Passphrase")
        lbl.set_xalign(0)
        lbl.get_style_context().add_class("section-label")
        self.card.pack_start(lbl, False, False, 0)

        pw_entry = Gtk.Entry()
        pw_entry.set_visibility(False)
        pw_entry.set_placeholder_text("Enter LUKS2 passphrase...")
        self.card.pack_start(pw_entry, False, False, 0)

        show_cb = Gtk.CheckButton(label="Show passphrase")
        show_cb.connect("toggled", lambda cb: pw_entry.set_visibility(cb.get_active()))
        self.card.pack_start(show_cb, False, False, 0)

        self._add_feedback_widgets()

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        unlock_btn = Gtk.Button(label="Unlock & Launch Sparrow")
        unlock_btn.get_style_context().add_class("primary-btn")

        ephemeral_btn = Gtk.Button(label="RAM-Only (No Persistence)")
        ephemeral_btn.get_style_context().add_class("secondary-btn")

        btn_row.pack_start(unlock_btn, True, True, 0)
        btn_row.pack_start(ephemeral_btn, False, False, 0)
        self.card.pack_start(btn_row, False, False, 0)

        def do_unlock(_widget: Any = None) -> None:
            pw = pw_entry.get_text()
            if not pw:
                self.error_lbl.set_text("Please enter your LUKS2 vault passphrase.")
                return
            pw_entry.set_text("")
            self._set_busy(True, "Deriving Argon2id key and unlocking LUKS2 vault...")

            def worker() -> None:
                res = vault_client.request({"cmd": "unlock", "passphrase": pw}, timeout=90.0)
                GLib.idle_add(self._on_unlock_done, res)

            threading.Thread(target=worker, daemon=True).start()

        unlock_btn.connect("clicked", do_unlock)
        pw_entry.connect("activate", do_unlock)
        ephemeral_btn.connect("clicked", lambda *_: self._start_ephemeral())

        GLib.idle_add(pw_entry.grab_focus)

    def _on_unlock_done(self, res: dict[str, Any]) -> bool:
        self._set_busy(False)
        if res.get("ok"):
            self.exit_code = 0
            Gtk.main_quit()
        else:
            self.error_lbl.set_text(res.get("error", "Failed to unlock vault."))
        return False

    def _build_init_view(self, status: dict[str, Any]) -> None:
        boot_disk = status.get("boot_disk", "USB")
        free_mb = status.get("free_space_mb", 0)

        self._add_header(
            "Initialize Encrypted Wallet Persistence",
            "No LUKS2 wallet vault was found on this USB drive. You can create one now on "
            "the remaining unallocated USB space, or continue in ephemeral RAM-only mode.",
        )

        info = Gtk.Label(
            label=f"Target Boot USB: {boot_disk}  ({free_mb} MiB unallocated space available)\n"
            f"Encryption:      LUKS2 · AES-256-XTS (512-bit) · Argon2id KDF\n"
            f"Scope:           Exclusively /home/kiosk/wallet — OS stays read-only"
        )
        info.set_xalign(0)
        info.get_style_context().add_class("info-box")
        self.card.pack_start(info, False, False, 0)

        lbl1 = Gtk.Label(label=f"New Vault Passphrase (minimum {MIN_PASSPHRASE_LEN} characters)")
        lbl1.set_xalign(0)
        lbl1.get_style_context().add_class("section-label")
        self.card.pack_start(lbl1, False, False, 0)

        pw1 = Gtk.Entry()
        pw1.set_visibility(False)
        pw1.set_placeholder_text("Choose a strong passphrase...")
        self.card.pack_start(pw1, False, False, 0)

        lbl2 = Gtk.Label(label="Confirm Passphrase")
        lbl2.set_xalign(0)
        lbl2.get_style_context().add_class("section-label")
        self.card.pack_start(lbl2, False, False, 0)

        pw2 = Gtk.Entry()
        pw2.set_visibility(False)
        pw2.set_placeholder_text("Re-enter passphrase...")
        self.card.pack_start(pw2, False, False, 0)

        show_cb = Gtk.CheckButton(label="Show passphrases")

        def toggle_show(cb: Gtk.CheckButton) -> None:
            vis = cb.get_active()
            pw1.set_visibility(vis)
            pw2.set_visibility(vis)

        show_cb.connect("toggled", toggle_show)
        self.card.pack_start(show_cb, False, False, 0)

        self._add_feedback_widgets()

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        init_btn = Gtk.Button(label="Create LUKS2 Vault & Launch Sparrow")
        init_btn.get_style_context().add_class("primary-btn")

        ephemeral_btn = Gtk.Button(label="Skip (RAM-Only)")
        ephemeral_btn.get_style_context().add_class("secondary-btn")

        btn_row.pack_start(init_btn, True, True, 0)
        btn_row.pack_start(ephemeral_btn, False, False, 0)
        self.card.pack_start(btn_row, False, False, 0)

        def do_init(_widget: Any = None) -> None:
            p1 = pw1.get_text()
            p2 = pw2.get_text()
            if len(p1) < MIN_PASSPHRASE_LEN:
                self.error_lbl.set_text(
                    f"Passphrase is too short ({len(p1)} chars). Minimum is {MIN_PASSPHRASE_LEN} characters."
                )
                return
            if p1 != p2:
                self.error_lbl.set_text("Passphrases do not match.")
                return
            pw1.set_text("")
            pw2.set_text("")
            self._set_busy(True, "Creating partition, formatting LUKS2 + ext4 vault (this takes ~10-20s)...")

            def worker() -> None:
                res = vault_client.request({"cmd": "init", "passphrase": p1}, timeout=180.0)
                GLib.idle_add(self._on_unlock_done, res)

            threading.Thread(target=worker, daemon=True).start()

        init_btn.connect("clicked", do_init)
        pw1.connect("activate", lambda *_: pw2.grab_focus())
        pw2.connect("activate", do_init)
        ephemeral_btn.connect("clicked", lambda *_: self._start_ephemeral())

        GLib.idle_add(pw1.grab_focus)

    def _build_unavailable_view(self, status: dict[str, Any]) -> None:
        boot_disk = status.get("boot_disk")
        reason = (
            f"Boot USB ({boot_disk}) has insufficient free space (< 64 MiB) to create a LUKS2 partition."
            if boot_disk
            else "System was not booted from a writable USB flash drive."
        )
        self._add_header("Persistence Unavailable", reason)
        self._add_feedback_widgets()

        eph_btn = Gtk.Button(label="Launch Sparrow in Ephemeral RAM-Only Mode")
        eph_btn.get_style_context().add_class("primary-btn")
        eph_btn.connect("clicked", lambda *_: self._start_ephemeral())
        self.card.pack_start(eph_btn, False, False, 0)

    def _build_post_exit_view(self, status: dict[str, Any]) -> None:
        mode = status.get("mode", "luks2")
        desc = (
            "Your LUKS2 encrypted wallet vault is still mounted at /home/kiosk/wallet."
            if mode == "luks2"
            else "Running in ephemeral RAM-only mode (wallets are not persisted)."
        )
        self._add_header("Sparrow Wallet Closed", desc)
        self._add_feedback_widgets()

        row1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        reopen_btn = Gtk.Button(label="Reopen Sparrow Wallet")
        reopen_btn.get_style_context().add_class("primary-btn")
        reopen_btn.connect("clicked", self._on_reopen)
        row1.pack_start(reopen_btn, True, True, 0)

        lock_btn = Gtk.Button(label="Lock Vault" if mode == "luks2" else "End Session")
        lock_btn.get_style_context().add_class("secondary-btn")
        lock_btn.connect("clicked", self._on_lock)
        row1.pack_start(lock_btn, False, False, 0)
        self.card.pack_start(row1, False, False, 0)

        row2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        reboot_btn = Gtk.Button(label="Reboot")
        reboot_btn.get_style_context().add_class("secondary-btn")
        reboot_btn.connect("clicked", lambda *_: self._power("reboot"))
        row2.pack_start(reboot_btn, True, True, 0)

        shutdown_btn = Gtk.Button(label="Shut Down")
        shutdown_btn.get_style_context().add_class("danger-btn")
        shutdown_btn.connect("clicked", lambda *_: self._power("poweroff"))
        row2.pack_start(shutdown_btn, True, True, 0)
        self.card.pack_start(row2, False, False, 0)

    def _start_ephemeral(self) -> None:
        self._set_busy(True, "Mounting ephemeral RAM-only wallet directory...")

        def worker() -> None:
            res = vault_client.request({"cmd": "ephemeral"}, timeout=30.0)
            GLib.idle_add(self._on_unlock_done, res)

        threading.Thread(target=worker, daemon=True).start()

    def _on_reopen(self, _btn: Gtk.Button) -> None:
        self.exit_code = 0
        Gtk.main_quit()

    def _on_lock(self, _btn: Gtk.Button) -> None:
        self._set_busy(True, "Unmounting /home/kiosk/wallet and wiping LUKS2 key from RAM...")

        def worker() -> None:
            res = vault_client.request({"cmd": "lock"}, timeout=60.0)

            def done() -> bool:
                if res.get("ok"):
                    self.exit_code = 10
                    Gtk.main_quit()
                else:
                    self._set_busy(False)
                    self.error_lbl.set_text(res.get("error", "Failed to lock vault."))
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()

    def _power(self, action: str) -> None:
        self._set_busy(True, f"Locking vault and initiating {action}...")

        def worker() -> None:
            res = vault_client.request({"cmd": action}, timeout=60.0)

            def done() -> bool:
                if res.get("ok"):
                    self.exit_code = 20
                    Gtk.main_quit()
                else:
                    self._set_busy(False)
                    self.error_lbl.set_text(res.get("error", f"Failed to execute {action}."))
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()


def main() -> int:
    post_exit = "--post-exit" in sys.argv
    PID_FILE.write_text(f"{os.getpid()}\n", encoding="utf-8")
    try:
        win = VaultWindow(post_exit=post_exit)

        def _on_rescale() -> bool:
            if not win.busy:
                win._cancel_poll_timer()
                win.exit_code = 15
                Gtk.main_quit()
                return False
            return True

        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGUSR1, _on_rescale)

        win.show_all()
        win.maximize()
        Gtk.main()
        return win.exit_code
    finally:
        try:
            if PID_FILE.exists() and PID_FILE.read_text(encoding="utf-8").strip() == str(os.getpid()):
                PID_FILE.unlink()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
