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
