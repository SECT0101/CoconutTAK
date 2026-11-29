#!/bin/bash
# CoconutTAK for Linux, Raspberry Pi and macOS.
# Starts coconuttak.py as root, which Hak5's wifi_coconut tool needs for USB access.
# Usage: ./coconuttak.sh           run CoconutTAK (web console on port 8484)
#        ./coconuttak.sh --list    find the wifi_coconut tool and list the Coconuts plugged in
cd "$(dirname "$0")" || exit 1
PY=$(command -v python3 || true)
if [ -z "$PY" ]; then
    echo "Python 3 is not installed. Linux: sudo apt install python3   macOS: xcode-select --install"
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$PY" -u coconuttak.py "$@"
fi
exec "$PY" -u coconuttak.py "$@"
