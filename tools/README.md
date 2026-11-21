# EasyFW tools

Small helpers for testing EasyFW. Not part of the shipped app.

## flood_tester.exe

Simulates a burst of outbound TCP connection attempts so you can see EasyFW raise its
**flood** and **port-scan** alerts. It only opens and closes sockets — no data is sent,
nothing is spoofed, no raw packets. For testing your own PC and LAN only; it refuses a
public internet target unless you pass `--i-own-this`.

### Run

```
tools\flood_tester.exe                         Flood localhost (safe default)
tools\flood_tester.exe -t 192.168.1.50         Flood a device on your LAN
tools\flood_tester.exe -r 400 -c 3000          Harder, faster flood
tools\flood_tester.exe --scan -t 192.168.1.50  Scan ports 1-1024 on a LAN device
tools\flood_tester.exe --help                  All options
```

| Option | Meaning | Default |
|---|---|---|
| `-t, --target <ip\|host>` | Where to connect | `127.0.0.1` (this PC) |
| `-p, --port <n>` | Port, flood mode | `9` |
| `-c, --count <n>` | How many attempts | `400` |
| `-r, --rate <n>` | Attempts per second | `200` |
| `-s, --seconds <n>` | Run for a time instead of a count | — |
| `--scan` | Sweep a range of ports | off |
| `--ports <a-b>` | Port range for `--scan` | `1-1024` |
| `--i-own-this` | Allow a public target | off |

### Making the alerts actually fire

EasyFW spots floods from the connection attempts **Windows Firewall blocks and logs**. So:

- **Loopback (127.0.0.1) isn't filtered by Windows Firewall**, so the default localhost run
  won't reach EasyFW's detector. Use it only to check the tool itself.
- **To trigger the "app is flooding the network" alert**, aim at this PC's own LAN address or
  another device, e.g. `-t 192.168.1.50`. With EasyFW on, those attempts are blocked and logged,
  and `flood_tester` easily passes the threshold (250 attempts in 10 seconds).
- **The port-scan alert watches inbound blocked attempts from one address.** Run `flood_tester
  --scan` on a *different* device, targeting this PC, to set it off.

### Build

```
dotnet build tools\FloodTester\FloodTester.csproj -c Release
```

The exe lands in `tools\FloodTester\bin\Release\flood_tester.exe`; the copy in `tools\` is the
built one.
