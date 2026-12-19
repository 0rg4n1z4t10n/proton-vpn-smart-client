#!/bin/sh
# Removes SmartVPN and its helper. Run with: sudo sh uninstall.sh
launchctl bootout system/dev.smartvpn.daemon 2>/dev/null
rm -f /Library/LaunchDaemons/dev.smartvpn.daemon.plist /Library/PrivilegedHelperTools/smartvpnd /usr/local/bin/smartvpn-mcp
rm -rf "/Applications/SmartVPN.app" "/Library/Application Support/SmartVPN"
pkgutil --forget dev.smartvpn.pkg 2>/dev/null
echo "SmartVPN removed"
