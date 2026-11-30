#!/usr/bin/env bash
# Sparrow Wallet Kiosk — X11 Session Orchestrator
# Launched by `startx` as unprivileged user `kiosk` on tty1.
set -uo pipefail

export HOME="/home/kiosk"
export LANG="C.UTF-8"

# Auto-detect display DPI/resolution and generate scaled Openbox config
/usr/bin/python3 /usr/lib/sparrow-kiosk/display_scale.py init >/dev/null 2>&1 || true

OB_CFG="/tmp/sparrow-openbox-rc.xml"
[[ -f "${OB_CFG}" ]] || OB_CFG="/usr/lib/sparrow-kiosk/openbox-rc.xml"

# Start locked-down Openbox window manager FIRST so Xorg has a persistent client
# and will not reset root-window properties (Xft.dpi / background) between commands.
openbox --config-file "${OB_CFG}" &
OB_PID=$!

# Brief wait for window manager readiness
sleep 0.5

# Now apply backdrop, disable screen blanking, and persist Xft.dpi to RESOURCE_MANAGER
xsetroot -solid "#0b1120" >/dev/null 2>&1 || true
xset s off -dpms >/dev/null 2>&1 || true
/usr/bin/python3 /usr/lib/sparrow-kiosk/display_scale.py apply >/dev/null 2>&1 || true

# Start persistent minimal top status & power bar
/usr/bin/python3 /usr/lib/sparrow-kiosk/kiosk-bar.py &
BAR_PID=$!

cleanup() {
    kill "${BAR_PID}" "${OB_PID}" 2>/dev/null || true
}
trap cleanup EXIT

is_vault_ready() {
    /usr/bin/python3 -c '
import sys
sys.path.insert(0, "/usr/lib/sparrow-kiosk")
import vault_client
r = vault_client.request({"cmd": "status"}, timeout=10.0)
sys.exit(0 if r.get("ok") and r.get("vault_state") in ("unlocked", "ephemeral") else 1)
'
}

# Wait briefly for sparrow-vaultd socket on initial boot
for _ in $(seq 1 20); do
    [[ -S /run/sparrow-vault/vaultd.sock ]] && break
    sleep 0.25
done

# Infinite kiosk session loop (no shell drop possible)
while true; do
    if ! is_vault_ready; then
        /usr/bin/python3 /usr/lib/sparrow-kiosk/vault-ui.py
        rc=$?
        if [[ "${rc}" -eq 15 ]]; then
            # Display scale changed live — immediately redraw vault UI at new DPI
            continue
        fi
        if [[ "${rc}" -eq 20 ]]; then
            # Shutdown/reboot in progress
            sleep 30
            continue
        fi
        if [[ "${rc}" -ne 0 ]]; then
            sleep 0.5
            continue
        fi
    fi

    # Launch Sparrow Wallet (blocks until closed, rescaled, or killed by Lock Vault)
    /usr/bin/sparrow-kiosk-launch || true

    # If user requested live Sparrow reload after changing display scale, relaunch immediately
    if [[ -f /tmp/sparrow-relaunch ]]; then
        rm -f /tmp/sparrow-relaunch
        continue
    fi

    # If the user clicked Lock Vault from the top bar, vault is now locked -> return to unlock UI
    if ! is_vault_ready; then
        continue
    fi

    # Otherwise user closed Sparrow window while vault stayed open -> show post-exit prompt
    /usr/bin/python3 /usr/lib/sparrow-kiosk/vault-ui.py --post-exit
    rc=$?
    if [[ "${rc}" -eq 15 ]]; then
        continue
    fi
    if [[ "${rc}" -eq 20 ]]; then
        sleep 30
    fi
done
