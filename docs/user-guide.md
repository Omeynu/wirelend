# User guide

## Share by cable

1. Connect the two PCs with an Ethernet cable. A USB Ethernet adapter works too.
2. Choose **By cable**, then **Share the connection**, and accept the Windows prompt.
3. The other PC gets its address by itself. Its name appears on the right once it is connected.

Wirelend refuses to share on a port that already leads to a router: two devices would then hand out addresses on the same
network.

## Share over Wi-Fi

Choose **Over Wi-Fi**, then **Share the connection**. Join the network from the other device with the password or the QR code
in **Show details › Join**. To change the name, password or band, stop sharing first.

## On the other PC

Installing Wirelend there is optional. When it finds that the PC uses a shared connection, it shows the client screen:

- **Diagnosis** checks the link with the sharing PC, the address, site names (DNS) and Internet, and says where the problem is.
- **Repair the connection** sets the address and DNS back to automatic, asks for a new address and clears the DNS cache.
  Windows asks for permission.
- **Data** counts what this PC uses.

### Pair the two PCs

1. On the sharing PC, open **Settings**, then **Pair a device**. Windows asks for permission once, to let paired devices
   through the firewall.
2. On the client, open the tab named after the sharing PC and enter the code.

The client can then see the source and data usage, and ask for the backup source or a port. Each request must be accepted on
the sharing PC within 2 minutes.

The code works once, for 2 minutes, and allows three mistakes. Exchanges are encrypted. The sharing PC listens on port 47137
only on the shared network, and only while a device is paired or a code is shown. The pairing library, `spake2`, has not had
an independent audit.

## Stop sharing

Sharing stops when you choose **Stop sharing**, when you quit from the icon near the clock, or when Windows shuts down. Closing
the window does not quit, unless **Stay near the clock** is off.

A second `wirelend.exe` process runs while you share. It turns sharing off if the app closes or crashes. After a power cut, cable
sharing may still look enabled in Windows, but it does not restart by itself.

## Details

| Tab | What it shows |
|---|---|
| Join | QR code and Wi-Fi settings |
| Devices | who is connected, with **Rename** |
| Data | data used each day, and the monthly warning |
| Ports | ports opened to the other PC (cable only, experimental) |
| Adapters | network adapters of this PC and current speed |

### Ports

Opened ports are removed each time sharing stops, and opened again the next time you share. To be reached from the Internet,
also open the port on your router, towards this PC. Open only what you need: anyone who can reach the port can reach the
program behind it.

## Settings

- **Backup source**: takes over about 10 seconds after the main connection fails. By cable, Windows requires your permission
  for each change, so Wirelend shows a button instead.
- **Start with Windows**, off by default: Wirelend opens near the clock when you sign in and resumes the sharing that was on
  when it closed. By cable, Windows asks for permission each time. If you move the portable version, turn this off and on
  again.
- **Prevent sleep**, **Keep Wi-Fi on**, **Stay near the clock** and **Notifications** are on by default.

## The other PC has no Internet

- On the other PC, set the network adapter to get its address automatically (DHCP).
- A VPN or a security suite on the sharing PC can block sharing. Try again with it turned off.
- Stop sharing, then share again.

If that does not help, [open a bug report](https://github.com/Omeynu/wirelend/issues/new/choose).

## What Wirelend changes on your PC

- Internet Connection Sharing and Mobile Hotspot, the two Windows features it drives.
- `%APPDATA%\Wirelend`, or `Wirelend-data` next to the portable version: settings, data usage and the keys of paired
  devices. Do not share this folder.
- A firewall rule named "Wirelend (paired devices)": only if you pair a device.
- `HKEY_CURRENT_USER\Software\Classes\AppUserModelId\Wirelend`: the name shown in notifications.
- `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`: only with **Start with Windows**.

To remove Wirelend, turn off **Start with Windows**, quit, then uninstall it from
Windows Settings, or delete the portable file. Your settings stay in the folder above until you delete it.

## Check your download

GitHub builds each release from this source code and records it. With the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify wirelend-setup.exe --repo Omeynu/wirelend
```

Or compare `Get-FileHash wirelend-setup.exe` in PowerShell with `SHA256SUMS.txt` from the release.
