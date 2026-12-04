<div align="center">

# 🛡️ EasyFW

**A simple opt-in firewall for Windows.**
Nothing reaches the network until you approve it.

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4)
![.NET Framework 4.8](https://img.shields.io/badge/.NET%20Framework-4.8-512BD4)
![Version](https://img.shields.io/badge/version-4.0.0-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-2EA44F)
[![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial-orange)](LICENSE)

![EasyFW Connections tab](docs/images/connections.png)

</div>

## Why EasyFW?

By default, Windows lets almost any program connect out to the internet. EasyFW turns that around: every app is blocked until you decide. When a new app tries to connect, it appears in a list and you choose whether to accept or block it.

EasyFW doesn't add its own filtering engine or kernel driver. It sets up **Windows Firewall** for you, so the Windows services `MpsSvc` and `BFE` do the blocking.

## Features

**Control**
- **Blocks by default:** incoming and outgoing traffic is blocked for every app without a rule. Essential DNS and DHCP stay allowed.
- **Requests you can act on:** each new app shows up once, with its remote IP, ports, protocol and whether it's signed. Sort by any column; requests from the LAN are highlighted.
- **Rules per app:** accept or block an app on all ports, or only on the ones you list, such as `80, 443, 8000-8100`.
- **For a while:** make a rule last forever, until Windows restarts, or for 10 minutes, 30 minutes or 1 hour.
- **Hours:** let an app connect only on certain days and times, such as games on weekends from 10:00 to 20:00.
- **Internet and LAN per app:** keep an accepted app off the internet, off the LAN, or limited to the LAN subnets you tick.
- **Path and keyword rules:** accept or block every app in a folder (`C:\Games\*.*`) or with a word in its path. Accept only goes to apps with a valid digital signature.
- **Lockdown:** one button blocks every app except the ones you choose, and puts everything back when it ends.
- **Block countries:** cut all traffic with whole countries, for every app.
- **Blocklists:** block known bad addresses from Spamhaus DROP, FireHOL Level 1, abuse.ch Feodo Tracker and Emerging Threats, updated daily.
- **Password (optional):** ask for a password before protection is turned off, EasyFW exits, or any rule or option changes.

**See what's happening**
- **Live connections:** a sortable, filterable list of active and attempted connections, marked accepted or blocked, with host names, countries and flags.
- **Top connections:** the busiest traffic, grouped by app, remote address and port.
- **World Map:** a live map of where traffic goes and comes from, with outgoing, incoming and blocked arcs, and a timeline to look back 30 minutes.
- **Bandwidth:** live data rates for the PC, the internet and the LAN, down and up, for every app, with a graph of the last minutes.
- **Ports & Shares:** every port this PC listens on, whether the network can reach it, who connected to it, and every shared folder with who is using it.
- **Established:** every connection open right now, with the app, process id, source and destination IP/host/port, status and country.
- **Top Destinations:** the destinations your apps connect out to most, highlighting the ones used every day over the last 10 days, with which apps use them.
- **Security Watch:** checks Windows Firewall and Windows Defender every 5 minutes and alerts on changes made outside EasyFW - a rule added, the firewall turned off, Defender protection disabled, or a Defender exclusion added.
- **App log:** right-click any app to see everything it did in the last hour.
- **Alerts:** a notice when traffic suddenly floods, when someone scans this PC's ports, or when an app tries an address on a blocklist.
- **Your public IP** beside the status, with its country.

**Upkeep**
- **Tamper check:** once a minute, EasyFW switches off new allow rules added by installers and re-applies the block defaults if something changed them.
- **Automatic updates:** with your agreement, EasyFW installs new releases from GitHub by itself.
- **Export and import** rules, **copy** any row or path, and arrange the **columns** your way.
- **Your choice on exit:** put Windows Firewall back the way it was, or keep blocking while EasyFW is closed.

| Decide what each app can do | See where traffic goes |
|---|---|
| ![Rules & Requests tab](docs/images/rules.png) | ![World Map tab](docs/images/map.png) |
| **Data rates per app, internet and LAN** | **Open ports and shared folders** |
| ![Bandwidth tab](docs/images/bandwidth.png) | ![Ports & Shares tab](docs/images/ports.png) |

What's new in each version is in [CHANGELOG.md](CHANGELOG.md).

## Before you run it

> [!WARNING]
> **EasyFW blocks everything as soon as it starts**, including your browser and remote access tools such as RDP, VNC and TeamViewer. If you manage the PC remotely, you can lock yourself out. Approve those tools first, or use a PC you can reach in person.

> [!TIP]
> **Try it safely first:** `EasyFW.exe --demo` uses simulated traffic and never touches Windows Firewall.

If you lose network access and the app won't help, exit EasyFW and run `EasyFW.exe --restore`.

## Download

1. Get `EasyFW-4.0.0-windows.zip` from the [latest release](https://github.com/ahmedosama80/EasyFW/releases/latest).
2. Unzip it to a folder of its own, keeping the files together. `dbip-country-lite.csv.gz` must stay beside `EasyFW.exe` for the Country column to work.
3. Run `EasyFW.exe --demo` to try it, then `EasyFW.exe` for real.

EasyFW needs .NET Framework 4.8, which current Windows 10 and 11 versions already include. The exe isn't code-signed, so Windows SmartScreen may warn you the first time.

## Build from source

You need Windows, the [.NET SDK](https://dotnet.microsoft.com/download) and the [.NET Framework 4.8 Developer Pack](https://dotnet.microsoft.com/download/dotnet-framework/net48).

```
git clone https://github.com/ahmedosama80/EasyFW.git
cd EasyFW
dotnet build EasyFW.sln -c Release
src\EasyFW\bin\Release\EasyFW.exe --demo
```

Every launch asks for administrator rights, including `--demo`. To debug from VS Code, run VS Code as administrator.

| Command | What it does |
|---|---|
| `EasyFW.exe` | Normal use. **Blocks everything straight away**, then runs setup on first launch. |
| `EasyFW.exe --demo` | Simulated traffic. Never touches Windows Firewall. |
| `EasyFW.exe --monitor-only` | Shows real active connections. Changes nothing and can't block anything. |
| `EasyFW.exe --restore` | **Recovery.** Puts Windows Firewall back as it was, then exits. |
| `EasyFW.exe --tray` | Starts hidden in the tray. Used by Start at logon. |

Closing the window only hides EasyFW to the tray, and protection stays on. **Exit**, in the main window or the tray menu, asks what to do:

- **Turn off protection and exit** puts Windows Firewall back as it was.
- **Keep protection on and exit** leaves Windows Firewall blocking every app without an Accept Always rule. New apps are blocked without asking until EasyFW runs again. To undo it, start EasyFW and exit with the first choice, or run `EasyFW.exe --restore`.

## How it works

| Need | Source |
|---|---|
| Enforcement | Windows Firewall, through the `HNetCfg` COM API |
| Attempted connections | Security log events 5156 and 5157, watched live |
| Active connections and open ports | `GetExtendedTcpTable` and `GetExtendedUdpTable`, polled every second |
| Data rates | The `Microsoft-Windows-Kernel-Network` events (ETW), read live in a session named `EasyFW-Network` |
| Shared folders | WMI: `Win32_Share` and `Win32_ServerConnection` |
| Signatures | `WinVerifyTrust`, with Windows catalogs, offline |

<details>
<summary><b>What happens when protection turns on</b></summary>

1. Saves the current default policy and audit setting to disk.
2. Records all existing allow rules, then switches them off. Left on, they would let apps bypass the opt-in.
3. Adds the essential-networking rules and your app rules.
4. Sets inbound and outbound defaults to block on all profiles.
5. Turns on the Filtering Platform Connection audit, which produces the log events.
6. Closes open connections the rules don't allow, and keeps doing so every second.

If any step fails, the changes are rolled back.

Windows commits each rule change separately, about 8 a second, so turning protection on or off takes around two minutes on a PC with 900 allow rules. The window shows progress, and EasyFW won't exit until it finishes. If it's killed part-way:

- **While turning on:** the next launch finishes turning it on.
- **While turning off:** the next launch turns it back on. Use `--restore` to finish turning it off.

Protection always comes on when EasyFW starts, so turning it off lasts until the next launch.

Turning protection off reverses all of this using the saved state. It does not turn Windows Firewall off. If Windows shuts down or the process is killed while protection is on, Windows Firewall stays blocking until EasyFW next starts and exits, or until you run `--restore`.

</details>

<details>
<summary><b>How port rules and columns work</b></summary>

- **Accept on ports** lets the app use only the ports you list.
- **Block on ports** stops only those ports and lets the app use all others, because a plain block adds nothing when everything is already blocked.
- Rules cover TCP and UDP. Outgoing traffic is matched on the remote port and incoming on the local port. Ping rules have no ports.
- **Src Port** belongs to whoever started the connection, so on an incoming connection it's the other computer's port. Rules match **Dest Port**.
- **Status** says Accepted only for a connection that completed. Sockets that are listening, bound or still connecting show `-`, because the firewall hasn't ruled on them.

</details>

<details>
<summary><b>How internet and LAN limits work</b></summary>

- An accept rule can turn off **Internet access**, and choose **All LAN**, **Only these subnets** or **No LAN**. Edit a rule to change them.
- **LAN** means the subnets of this PC's connected Ethernet and Wi-Fi adapters (virtual, VPN and Bluetooth adapters don't count), plus link-local addresses (`169.254.x`, `fe80::/10`), broadcast and multicast so devices can still find each other. It follows the network: join another Wi-Fi and the LAN moves with you, and rules with LAN limits are rebuilt. **Internet** is every other routable address, including private addresses reached another way, such as through a VPN.
- The subnet list shows this PC's connected networks. You can also add any subnet or single address, such as `192.168.1.0/24` or `192.168.1.20`.
- The limits become remote-address ranges on the app's Windows Firewall rules. EasyFW also closes open connections that fall outside them.
- Block rules ignore these settings: blocked ports stay blocked for every address.
- Name lookups still work for a LAN-only app, because they go through the Windows DNS service.

</details>

<details>
<summary><b>How Top Connections counts</b></summary>

- Connections by the same app, in the same direction, to the same remote address and destination port count as one group, whatever local port each one used.
- Each group shows how many times a connection was accepted and blocked in the chosen **Period**: the last 10 minutes, 30 minutes or hour. Periods count whole minutes, including the current one. **Reset counts** starts from zero.
- The counts are connections, not data volume. Data volume per app is on the **Bandwidth** tab.
- Rank by total, blocked or accepted. Right-click a group to accept or block its app.

</details>

<details>
<summary><b>Where host names and countries come from</b></summary>

- **Host names** come from reverse DNS, looked up in the background a few at a time and cached until EasyFW closes. Only addresses on screen are looked up. The lookups go to your usual DNS server through the Windows DNS service. An address with no reverse name stays blank.
- **Countries** come from the free [DB-IP](https://db-ip.com) "IP to Country Lite" database, which ships beside the exe as `dbip-country-lite.csv.gz`. Lookups happen on this PC, so no address is sent anywhere. Addresses on your LAN show **Local network**.
- DB-IP updates the database monthly. To update, download a newer `dbip-country-lite-YYYY-MM.csv.gz`, save it beside `EasyFW.exe` as `dbip-country-lite.csv.gz`, and restart EasyFW.
- Flags are the public-domain famfamfam icons by Mark James. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

</details>

<details>
<summary><b>When EasyFW itself goes online</b></summary>

EasyFW blocks everything, itself included, so it has its own rule for these: **its own exe, outgoing, HTTPS (port 443) only**. The rule exists only while one of them is on, and nothing about your PC is sent.

| What | Where | When | Turn off |
|---|---|---|---|
| Public IP | `api.ipify.org`, with `checkip.amazonaws.com` and `icanhazip.com` as backups | At start, every 15 minutes, and when the network changes | **Options > Show my public IP** |
| Updates | `api.github.com` and `github.com` | Once a day, only if you agreed when asked | **Options > Automatic updates from GitHub** |
| Blocklists | `spamhaus.org`, `github.com`, `abuse.ch`, `emergingthreats.net` | Once a day, only for the lists you ticked | **Options > Blocklists of bad addresses** |

An update is installed only if its size, GitHub's checksum and the version inside the exe all match. If anything fails, the old files go back.

</details>

<details>
<summary><b>How data rates are measured</b></summary>

- Windows reports every TCP and UDP send and receive with the process and remote address. EasyFW adds them up each second, by app, and splits them into internet and LAN.
- The figures count the data apps send and receive, not packet headers, so they read a few percent below Task Manager's network figure.
- This needs administrator rights, which EasyFW always has. If Windows refuses, the Bandwidth tab says why.
- Your PC talking to itself (loopback) isn't counted.

</details>

<details>
<summary><b>Where settings are stored</b></summary>

All of EasyFW's data lives next to the program itself: `config.json`, `destinations.json`, the log, the `blocklists` folder and downloaded updates all sit in the EasyFW folder beside `EasyFW.exe`. That folder is writable only by administrators, because a program that could edit the config could approve itself - so keep EasyFW installed where only administrators can write, such as `C:\Program Files\EasyFW`. (Earlier versions kept this data in `%ProgramData%\EasyFW`; it is moved beside the app automatically on first start.)

The password is stored only as a salted hash. If you forget it, delete the `PasswordHash` line from `config.json` as an administrator and restart EasyFW.

Import adds to your rules, and a rule for an app you already have a rule for replaces it. Only rules move, never protection state or the saved Windows Firewall settings.

EasyFW used to be called HomeFW. Exit any old copy first, or EasyFW won't start. On its first start EasyFW moves `%ProgramData%\HomeFW`, takes over the old firewall rules and moves the logon task.

</details>

## Known limits

- **It can't stop a program running as administrator.** Such a program can change the firewall directly. The one-minute check reduces this but doesn't prevent it.
- **Approval is per program file, not per service.** Accepting `svchost.exe` opens every service hosted in it, and the app warns you about that. The essential rules are narrower, limited to specific services and ports.
- **Loopback traffic isn't filtered,** because Windows Firewall doesn't filter it.
- **Some open connections can't be closed.** Windows Firewall only judges new connections, so EasyFW closes open ones itself. This covers IPv4 TCP only: IPv6 connections and UDP traffic can carry on until they end. Connections whose program can't be identified are left alone.
- **Ping can't be approved per app.** Windows logs pings under System, so blocked pings appear as their own **Ping (ICMP)** request, and accepting it lets every app ping.
- **Essential DNS is allowed for every app,** since it goes through the Windows DNS service. A blocked app can still cause name lookups.
- **Other firewalls and policies can interfere.** EasyFW refuses to turn on if Group Policy controls Windows Firewall. A security suite with its own firewall may take over from Windows Firewall, and then EasyFW's rules don't apply.
- **The Security log gets busier.** Event 5156 fires for every allowed connection, so older entries roll off sooner. The previous audit setting comes back when protection is turned off. If the setting's text can't be read, for example on a non-English Windows, it's left as is.
- **Start at logon runs the exe elevated with no prompt.** Install it under Program Files first, or another program could replace the file. The app warns you if you don't.
- **Hours and temporary rules switch only while EasyFW runs.** If you exit with protection kept on, rules stay as they were at exit until EasyFW starts again.
- **The password guards EasyFW's window only.** Someone with administrator rights can still change Windows Firewall directly.
- **Countries and blocklists are only as good as their data.** A few addresses are placed in the wrong country, and a list can contain a mistake: add an exception if a site you trust is blocked.

## Project status

EasyFW is early software. Its logic is covered by automated tests against a fake firewall, but real-world use so far is limited to a single PC, and not every feature has been exercised there. Try `--demo` first, and know how to use `--restore`.

## Development

```
dotnet run --project tests/EasyFW.Tests                  # logic tests against a fake firewall
dotnet run --project tests/EasyFW.Tests -- --probe       # real Windows APIs; writes are refused when not elevated
dotnet run --project tests/EasyFW.Tests -- --shots shots # renders each screen to PNG in demo mode
```

`--probe` reads the real firewall policy and rules. When not elevated, it also tries to write the current values back, to confirm Windows refuses. It skips that write when elevated.

| Folder | Contents |
|---|---|
| `src/EasyFW/Core` | Rules, pending requests, connection history, config, countries, blocklists, map and bandwidth logic, updates |
| `src/EasyFW/Platform` | Windows Firewall COM, audit policy, event log, connection tables, network events (ETW), shares, signatures, logon task |
| `src/EasyFW/UI` | Tray, main window, tabs, setup wizard |
| `src/EasyFW/Demo` | The no-op backend and simulated traffic behind `--demo` |
| `tests/EasyFW.Tests` | Logic tests, the real-API probe and the screenshot renderer |

The original request is in [docs/SPEC.md](docs/SPEC.md).

## License

**This software is for non-commercial use only**, under the [PolyForm Noncommercial License 1.0.0](LICENSE).

Developed by **Ahmed Osama Mohamed**. For a commercial license, contact [ahmed_osama@hotmail.com](mailto:ahmed_osama@hotmail.com).

Country data: [IP Geolocation by DB-IP](https://db-ip.com), under CC BY 4.0. Flag icons by Mark James, public domain. Details are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
