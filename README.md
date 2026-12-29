<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/main-dark.png" />
    <img alt="Wirelend sharing a Wi-Fi connection with another PC through an Ethernet cable" src=".github/assets/main-light.png" width="760" />
  </picture>
</p>

<h1 align="center">Wirelend</h1>

<p align="center">Share one Windows PC's Internet connection with another PC, by Ethernet cable or over Wi-Fi.</p>

<p align="center">
  <a href="https://ko-fi.com/omeynu"><img alt="Support me on Ko-fi" src="https://ko-fi.com/img/githubbutton_sm.svg" /></a>
  <br />
  <sub>I build Wirelend in my free time, and it is free for everyone. If it gets your PC online, a small tip means a lot. Thank you!</sub>
</p>

<p align="center">
  <a href="https://github.com/Omeynu/wirelend/releases/latest"><b>Download</b></a>
  <span> · </span>
  <a href="docs/user-guide.md">User guide</a>
  <span> · </span>
  <a href="CHANGELOG.md">Release notes</a>
</p>

<p align="center">
  <a href="https://github.com/Omeynu/wirelend/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/Omeynu/wirelend" /></a>
  <a href="https://github.com/Omeynu/wirelend/actions/workflows/build.yml"><img alt="Build status" src="https://github.com/Omeynu/wirelend/actions/workflows/build.yml/badge.svg" /></a>
  <a href="LICENSE"><img alt="License: GPL v3" src="https://img.shields.io/badge/license-GPL--3.0-blue" /></a>
</p>

Windows can already share its connection, but the settings are scattered and say little when something fails. Wirelend puts
them in one window that shows the path of your connection, who is using it, and where it breaks. Nothing to install on the
other PC.

## Install

1. On the PC that has Internet, get one of these from the
   [latest release](https://github.com/Omeynu/wirelend/releases/latest):
   - `wirelend-setup.exe` installs Wirelend and adds it to the Start menu. Recommended.
   - `wirelend-portable.exe` runs without installing and keeps its settings in a folder next to it.
2. Open Wirelend, choose **By cable** or **Over Wi-Fi**, then **Share the connection**.
3. On the other PC, plug in the cable or join the Wi-Fi network shown.

You need 64-bit Windows 10 (1607 or later) or Windows 11. Cable sharing asks for administrator permission; Wi-Fi sharing
needs a Wi-Fi adapter that can create a hotspot.

The program is not signed with a paid certificate, so SmartScreen may warn you the first time.
[Check that it comes from this source code](docs/user-guide.md#check-your-download).

## What you can do

**See who is connected.** Every device appears with its name and address, and you can rename it.

**Join over Wi-Fi with a QR code.** Set the network name, password and band without opening Windows settings.

![QR code, network name and password of the shared Wi-Fi network](.github/assets/wifi.png)

**Follow data usage.** See each day of the month and get a warning at the limit you choose. Useful when your connection is a
phone.

![Data used each day of the month](.github/assets/data.png)

**Keep the connection up.** Your PC stays awake while sharing, and a backup source can take over: by itself over Wi-Fi, in
one click by cable.

**Close the window.** Wirelend stays near the clock and tells you when the connection drops or a new device joins.

**Use it on the other PC too.** Wirelend sees that the PC is a client, tells you whether a problem comes from this PC or from
the one sharing, and can repair the connection. Pair the two with a code to ask for the backup source or a port: nothing
happens until someone accepts on the sharing PC.

![Client screen with the connection checks](.github/assets/client.png)

**Open ports to the other PC (experimental).** This relies on an old Windows feature that has not been confirmed to work on
Windows 11. [Tell us](https://github.com/Omeynu/wirelend/issues/new/choose) if it works for you.

The screenshots use sample data. The interface is in English and French, and follows the Windows light or dark theme.

## Good to know

- Windows can only share one connection by cable at a time. Starting one replaces any sharing you set up before.
- A fixed address on the Ethernet port is replaced. Wirelend warns you first.
- Data is counted only while Wirelend is running.

Wirelend has no telemetry. On a client PC, it checks the connection by looking up a Microsoft test address and opening a
connection to public DNS servers (1.1.1.1 or 8.8.8.8), without sending anything about you.

## Contributing

Bug reports and tests with other network adapters help the most. Start with the
[contributing guide](.github/CONTRIBUTING.md). To compile the app, see [Building from source](docs/building.md).

## Support the project

Wirelend is free, with no paid version and no ads. If it saves you time, you can
[leave a tip on Ko-fi](https://ko-fi.com/omeynu): it helps me keep improving it.

No budget? A star on this repository or a test on your PC helps too.

## License

Wirelend is released under the [GNU GPL v3](LICENSE). It is made with [Slint](https://slint.dev), and its other components
are listed in the [notices](THIRD-PARTY.md). The app was made by [Omeynu](https://github.com/Omeynu) with an AI assistant
(Claude) as a development partner.
