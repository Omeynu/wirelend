# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.4.0 - 2026-12-31

- Quitting Wirelend or shutting down Windows now turns sharing off and closes its ports, even if the app crashes.
- "Start with Windows", off by default, opens Wirelend near the clock and resumes the sharing that was on. It replaces "Resume
  after a restart".
- Stopping cable sharing no longer asks for permission.
- The installer closes Wirelend properly.

## 0.3.0 - 2026-12-29

- Client screen: open Wirelend on the PC that receives the connection to see where it comes from, find what is wrong, repair
  it and follow its data usage.
- Pair the two PCs with a 6-digit code. The client can then see the source and ask for a port or the backup source. Every
  request must be accepted on the sharing PC.
- Installer, next to the portable version.

## 0.2.0 - 2026-12-28

First public release.

- Share a connection by Ethernet cable or over Wi-Fi.
- See connected devices and rename them.
- Set up the Wi-Fi network and join it with a QR code.
- Follow data usage by day and month, with a warning limit.
- Backup source: automatic over Wi-Fi, one click by cable.
- Tray icon and notifications.
- Resume after a restart, prevent sleep, keep the hotspot on.
- Open ports to the other PC (experimental, not confirmed on Windows 11).
- English and French, light and dark themes.
