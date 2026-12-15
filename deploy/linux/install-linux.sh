#!/usr/bin/env bash
set -euo pipefail

# AetherDesk Linux Desktop Installer (Ubuntu / Debian / Arch Linux Wayland + Niri)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"

echo "==> Installing AetherDesk binaries & desktop integration..."
sudo install -Dm755 "$SCRIPT_DIR/aether-desktop" /usr/bin/aether-desktop
if [[ -f "$SCRIPT_DIR/aether-cli" ]]; then
    sudo install -Dm755 "$SCRIPT_DIR/aether-cli" /usr/bin/aether-cli
fi
if [[ -f "$SCRIPT_DIR/aetherdesk.desktop" ]]; then
    sudo install -Dm644 "$SCRIPT_DIR/aetherdesk.desktop" /usr/share/applications/aetherdesk.desktop
fi
if [[ -f "$SCRIPT_DIR/aetherdesk-256.png" ]]; then
    sudo install -Dm644 "$SCRIPT_DIR/aetherdesk-256.png" /usr/share/icons/hicolor/256x256/apps/aetherdesk.png
fi
if [[ -f "$SCRIPT_DIR/aetherdesk.service" ]]; then
    sudo install -Dm644 "$SCRIPT_DIR/aetherdesk.service" /usr/lib/systemd/user/aetherdesk.service
fi

echo "==> Configuring /dev/uinput permissions for Wayland (Niri / GNOME / KDE) & Lock Screen input..."
if [[ -f "$SCRIPT_DIR/99-aetherdesk-uinput.rules" ]]; then
    sudo install -Dm644 "$SCRIPT_DIR/99-aetherdesk-uinput.rules" /etc/udev/rules.d/99-aetherdesk-uinput.rules
fi
sudo groupadd -f input
if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
    sudo usermod -aG input "$TARGET_USER"
fi
sudo modprobe uinput || true
sudo udevadm control --reload-rules || true
sudo udevadm trigger /dev/uinput || true
if [[ -e /dev/uinput ]]; then
    sudo chgrp input /dev/uinput || true
    sudo chmod 0660 /dev/uinput || true
fi

echo "==> Installing passwordless Linux DRM hardware virtual display helper (monitor-off & +VDD support)..."
sudo install -d -m 0755 /usr/local/lib/aetherdesk
sudo tee /usr/local/lib/aetherdesk/drm-vdd-helper >/dev/null <<'AETHER_HELPER_EOF'
#!/bin/sh
set -eu
ACTION="${1:-}"
CARD="${2:-}"
CONN="${3:-}"
EDID="${4:-}"
case "$CARD" in ''|*[!0-9]*) exit 2 ;; esac
case "$CONN" in *[!A-Za-z0-9-]*) exit 2 ;; esac
case "$CONN" in HDMI-A-[0-9]*|DP-[0-9]*|DVI-D-[0-9]*|DVI-I-[0-9]*|VGA-[0-9]*) ;; *) exit 2 ;; esac
if [ -n "$EDID" ]; then
  case "$EDID" in /tmp/aetherdesk-edid-*.bin) ;; *) exit 2 ;; esac
  case "$EDID" in *..*|*[!A-Za-z0-9_./-]*) exit 2 ;; esac
fi
STATUS="/sys/class/drm/card${CARD}-${CONN}/status"
[ -e "$STATUS" ] || exit 3
if ! mountpoint -q /sys/kernel/debug 2>/dev/null; then
  mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
fi
EDID_NODE="/sys/kernel/debug/dri/${CARD}/${CONN}/edid_override"
TRIG_NODE="/sys/kernel/debug/dri/${CARD}/${CONN}/trigger_hotplug"
if [ "$ACTION" = "enable" ]; then
  if [ -n "$EDID" ] && [ -f "$EDID" ] && [ -e "$EDID_NODE" ]; then
    dd if="$EDID" of="$EDID_NODE" bs=256 count=1 status=none 2>/dev/null || cat "$EDID" > "$EDID_NODE" 2>/dev/null || true
  fi
  printf 'on\n' > "$STATUS"
  [ -e "$TRIG_NODE" ] && printf '1\n' > "$TRIG_NODE" 2>/dev/null || true
elif [ "$ACTION" = "disable" ]; then
  [ -e "$EDID_NODE" ] && printf 'reset' > "$EDID_NODE" 2>/dev/null || true
  printf 'detect\n' > "$STATUS"
  [ -e "$TRIG_NODE" ] && printf '1\n' > "$TRIG_NODE" 2>/dev/null || true
else
  exit 2
fi
AETHER_HELPER_EOF
sudo chmod 0755 /usr/local/lib/aetherdesk/drm-vdd-helper
sudo chown root:root /usr/local/lib/aetherdesk/drm-vdd-helper
{
    echo '%input ALL=(root) NOPASSWD: /usr/local/lib/aetherdesk/drm-vdd-helper'
    if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" && "$TARGET_USER" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/lib/aetherdesk/drm-vdd-helper"
    fi
} | sudo tee /etc/sudoers.d/aetherdesk-vdd.tmp >/dev/null
sudo chmod 0440 /etc/sudoers.d/aetherdesk-vdd.tmp
sudo chown root:root /etc/sudoers.d/aetherdesk-vdd.tmp
if command -v visudo >/dev/null 2>&1; then
    sudo visudo -cf /etc/sudoers.d/aetherdesk-vdd.tmp >/dev/null
fi
sudo mv -f /etc/sudoers.d/aetherdesk-vdd.tmp /etc/sudoers.d/aetherdesk-vdd

echo ""
echo "AetherDesk installed successfully!"
echo "Recommended runtime packages for hardware HEVC/H.264 (VAAPI/NVDEC) & PipeWire audio/portal:"
if command -v pacman >/dev/null 2>&1; then
    echo "  Arch Linux (Wayland + Niri):"
    echo "    sudo pacman -S --needed pipewire pipewire-pulse wireplumber xdg-desktop-portal-gnome \\"
    echo "      gstreamer gst-plugins-base gst-plugins-good gst-plugins-bad gst-plugin-va gst-plugin-pipewire noto-fonts-cjk"
elif command -v apt-get >/dev/null 2>&1; then
    echo "  Ubuntu / Debian:"
    echo "    sudo apt-get install -y pipewire pipewire-pulse xdg-desktop-portal \\"
    echo "      gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad \\"
    echo "      gstreamer1.0-vaapi gstreamer1.0-pipewire fonts-noto-cjk"
fi
echo ""
echo "Note: Log out and log back in once so your 'input' group membership takes effect for /dev/uinput."
