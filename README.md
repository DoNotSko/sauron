# Sauron — Network Attack & Monitor Dashboard

```
███████  █████  ██  ██ ██████   ██████  ███  ██
██      ██   ██ ██  ██ ██   ██ ██    ██ ████ ██
███████ ███████ ██  ██ ██████  ██    ██ ██ ████
     ██ ██   ██ ██  ██ ██   ██ ██    ██ ██  ███
███████ ██   ██  ████  ██   ██  ██████  ██   ██
```

> *Recreated by* **kizzycpt** *(concept by ringmst4r/DEATH-STAR)*

A terminal-based network security dashboard featuring a live 3D ASCII globe,
firewall log monitoring, intrusion detection, and network scanning — all in one
full-screen TUI.

---

## Live Demo

**Boot sequence** — the Eye of Sauronqqqq

<p align="center">
  <img src="docs/intro.gif" alt="Sauron intro — the Eye ignites, looks around, then stares with a fiery aura" width="820">
</p>

**Dashboard** — live attack globe, firewall feed, and neofetch-style system panel:

<p align="center">
  <img src="docs/demo.gif" alt="Sauron dashboard — rotating attack globe, live firewall feed, and system panel" width="820">
</p>

> Recorded with **placeholder data** — feed IPs use the reserved documentation
> ranges (`203.0.113.x`, `198.51.100.x`, `192.0.2.x`) and the system stats are
> dummy values, so no real host details are shown.

---

## Features

- **3D ASCII Globe** — real-time rotating Earth with attack origin markers
- **Live Firewall Feed** — tails UFW/iptables/journalctl and parses blocked connections
- **IP Intelligence** — geolocation + threat classification (CLOUD / HOSTING / ISP / SAFE)
- **IDS Mode** — ARP-based intrusion detection, baseline comparison, and alert logging
- **Net Scan Panel** — subnet scanner with interface selection (pick the NIC to scan), hostname, port, and OS detection
- **ARP Cache Poison** — interface-select ARP / VLAN double-tag MITM panel with armed / disengaged states
- **Mass IP Scanner** — multithreaded internet port sweep with on-panel **country selection** (enter an ISO code like `US` / `RU` → scans that country's CIDR blocks from the bundled GeoIP dataset), raw CIDR blocks, or random public IPv4 (`M` key)
- **Probe** — single-IP / batch port prober (`R` key): give it an IP or host, a few comma-separated ones, or a file of hosts, and it scans the common-port set and lists what's open with its service. Batch runs save a CSV next to the host file; every run streams to `database/probe/`
- **Operator Mode** — detailed stats: top IPs, top ports, protocol breakdown, scan attempts
- **Attack Detail Overlay** — deep-dive on the latest blocked connection
- **Menu launcher** — the globe shows a `Tab · Menu` hint; `Tab` opens an arrow-selectable list of every panel (↑ ↓ + `Enter`), or just press a panel's keyword to jump straight to it
- **7 Themes** — Matrix, Amber, Nord, Dracula, Mono, Rainbow, Skittles
- **CSV + Markdown Logging** — all attacks and IDS runs saved to `logs/`
- **Death Star Mode** — prebuilt feature cuz i like star wars

---

## Requirements

### Python
Python 3.8+

### Dependencies

```bash
# Debian / Ubuntu / Kali (recommended)
sudo apt install python3-psutil python3-blessed

# Or via pip
pip3 install psutil blessed --break-system-packages

# Or from requirements.txt
pip3 install -r requirements.txt --break-system-packages
```

### System Tools (optional but recommended)
| Tool | Purpose |
|------|---------|
| `ufw` | Firewall log source |
| `journalctl` | systemd journal log source (Arch / any systemd distro) |
| `dmidecode` | Motherboard / BIOS info |
| `xrandr` | Screen resolution detection |
| `nmap` | Enhanced port scanning (if integrated) |

---

## Installation

```bash
git clone https://github.com/kizzycpt/sauron.git
cd sauron
pip3 install -r requirements.txt --break-system-packages
```

---

## Usage

```bash
python3 sauron.py
```

### Options

```bash
python3 sauron.py --theme matrix       # Set startup theme
python3 sauron.py --rotation 30        # Globe rotation speed in seconds
python3 sauron.py --log-path /var/log/ufw.log  # Custom firewall log path
```

---

## Keybinds

| Key | Action |
|-----|--------|
| `Tab` | Open the menu — arrow-select a panel and `Enter`, or press its keyword; `Tab` returns to the globe |
| `Space` | Pause / resume globe rotation |
| `T` | Cycle theme |
| `D` | Toggle Death Star mode |
| `L` | Toggle lighting / shading |
| `P` | Toggle plus-char mode |
| `C` | Toggle legend bar |
| `A` | Toggle attack detail overlay |
| `O` | Toggle operator mode |
| `S` | Net scan: open panel → pick interface → scan (type a number, or a subnet base, then `Enter`) |
| `I` | IDS: Open → Start → Stop → Close (4-press cycle) |
| `X` | ARP poison: Open → Arm → Stop → Close (4-press cycle) |
| `M` | Mass IP scan: open → enter a country code (`US` / `RU` / …) or CIDR block(s), or blank for random → scan; `M` to stop, again to close |
| `R` | Probe: open → enter an IP / host, a few (comma-separated), or a file of hosts → scan open ports; `R` to stop, again to close |
| `Esc` | Back to the globe from any panel (quits when already on the globe) |
| `Q` | Quit |

---

## IDS Toggle Cycle

The IDS uses a deliberate 4-press cycle to prevent accidental scans:

```
Press 1 → Panel opens    (idle, no scan running)
Press 2 → Scan starts    (ARP sweep + port check begins)
Press 3 → Scan stops     (panel stays open, shows TERMINATED)
Press 4 → Panel closes   (returns to globe view)
```

---

## ARP Poison Toggle Cycle

> ⚠️ Offensive module. Use **only** on networks you own or are explicitly
> authorized to test.

The ARP cache-poison panel (`X`) uses the same 4-press cycle, with an
interface picker in between:

```
Press 1 → Panel opens       (payload armed, idle)
Press 2 → Arm + pick iface  (type the interface number, poison thread starts)
Press 3 → Disengage         (stops poisoning, panel stays open)
Press 4 → Panel closes      (returns to globe view)
```

---

## Mass IP Scanner

> ⚠️ Sweeps **random public IPv4** or whole **country IP ranges** across the
> internet. Use only on infrastructure you own or are authorized to test.

Press `M` to open the panel, then enter a target and press `Enter`:

| Input | Scans |
|-------|-------|
| ISO country code — `US`, `RU`, `CN`, `GB`, `DE`, … | that country's CIDR blocks (bundled GeoIP dataset in `variables/utils/country/`) |
| CIDR block(s) — `10.0.0.0/8` or `192.0.2.0/24,198.51.100.0/24` | the given ranges |
| *(blank)* | random public IPv4 |

```
Press M → open panel + target prompt
Enter  → scan starts   (hits stream to database/ip_scan/*.jsonl)
Press M → stop
Press M → close panel
```

The country → CIDR dataset loads lazily on the first country scan, then caches.

---

## Firewall Logging Setup

Sauron needs an active firewall log to display live data.

### Linux — UFW
```bash
sudo ufw enable
sudo ufw logging on
```

### Arch / systemd (journalctl)
```bash
# Add your user to the systemd-journal group
sudo usermod -aG systemd-journal $USER

# Log out and back in, then verify
groups | grep systemd-journal
```

### Windows

**1. Enable dropped-packet logging** (often already on). In an **Administrator**
PowerShell:
```powershell
netsh advfirewall set allprofiles logging droppedconnections enable
```
Or via the GUI: `Win+R → wf.msc → Properties → Logging → Log dropped packets = YES`.

**2. Fix the log permission.** By default `pfirewall.log` is owned by `SYSTEM`
and is **not readable** by a normal user — so the Live Feed stays empty and
Sauron reports *"log found but not readable"*. Grant your account read access in
an **Administrator** PowerShell:
```powershell
$log = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
icacls $log /grant "$($env:USERNAME):(R)"
```
Then relaunch. Alternatively, just run Sauron from an **Administrator** terminal.

**Easiest:** when Sauron warns at launch that logging isn't active, pick
**`[3] Fix it for me`** — it elevates (UAC/`sudo`/`pkexec` prompt) and runs the
enable + permission-grant for you, then re-checks. Works on Windows (`netsh` +
`icacls`) and Linux (`ufw logging on` + log read access).

If no readable log is found at launch, Sauron warns you, offers the one-key fix
above, and lets you continue without live data.

---

## Log Output

Human-readable logs are written under `logs/` (firewall attack CSV, IDS runs and
Markdown reports).

### Datasets (`database/`)

Every module also streams its results as **JSONL** (one JSON object per line),
separated by module name — convenient for analysis or model training:

```
database/
├── firewall/  attacks_<ts>.jsonl   # blocked connections
├── ip_scan/   scan_<ts>.jsonl      # mass scan hits
├── netscan/   scan_<ts>.jsonl      # discovered LAN hosts
├── ids/       run_<ts>.jsonl       # device inventory + alerts
└── arp/       run_<ts>.jsonl       # poison responses
```

Every row carries `module`, `run_id` and a UTC `ts`, so files can be concatenated
and still grouped by run. `database/` is gitignored — it can contain real
scanned / attacker IPs.

### CSV Fields (attacks)
`Timestamp, Source_IP, Dest_IP, Port, Protocol, Service, Country, City, ISP, Threat_Level, Attack_Type, Action`

---

## Project Structure

```
sauron/
├── sauron.py                    # Entry point (argparse, boot, Dashboard)
├── sauron.ico
├── requirements.txt
├── README.md
├── .gitignore
├── docs/
│   ├── intro.gif                # Boot-eye animation
│   └── demo.gif                 # Dashboard demo
├── frontend/
│   ├── dashboard.py             # Full-screen TUI renderer + input loop
│   ├── globe.py                 # 3D ASCII globe renderer
│   ├── animations.py            # Boot animation
│   ├── constants.py             # Version + ANSI colour helpers
│   └── icons.py                 # Earth map + Death Star art
├── modes/
│   ├── IDS.py                   # Intrusion detection module
│   ├── netscan.py               # Local subnet scanner
│   ├── ip_scan.py               # Mass IP sweep + country selection (wired to [M])
│   └── probe.py                 # Single-IP / batch port prober (wired to [R])
├── variables/
│   ├── ether/
│   │   ├── gateway.py           # Gateway / subnet detection
│   │   ├── icmp.py              # Ping / ICMP utilities
│   │   ├── L2.py                # ARP scanning
│   │   ├── mac.py               # MAC address helpers
│   │   └── ports.py             # Port scanner
│   ├── nodeinfo/
│   │   ├── firewall.py          # Firewall log parser + IP intelligence
│   │   ├── system_info.py       # Neofetch-style system info
│   │   ├── hostname.py          # Hostname resolution
│   │   ├── ip_intel.py          # IP threat classification
│   │   └── os.py                # OS fingerprinting
│   ├── poisons/
│   │   ├── ARP.py               # ARP / VLAN cache poison (wired to [X])
│   │   ├── DNS.py               # DNS poison module
│   │   ├── IP.py                # IP spoof module
│   │   └── URL.py               # URL module
│   └── utils/
│       ├── country/             # Bundled GeoIP: country → CIDR blocks (238 countries)
│       ├── dataset.py           # Shared JSONL dataset writer (database/)
│       ├── alerts.py            # Alert helpers
│       ├── baseline.py          # Baseline read/write
│       ├── inventory.py         # Device inventory
│       └── signals.py           # SIGINT handler
├── database/                    # Per-module JSONL datasets (gitignored)
└── logs/                        # Auto-generated log output (gitignored)
    ├── attacks_YYYY-MM-DD.csv
    └── IDS/
        ├── ids.log
        └── runs/
            └── YYYY-MM-DD/
                ├── devices.csv
                └── report.md
```


## Threat Classification

|-----------------------------------------------------------|
| Level     | Definition                                    |
|-----------|-----------------------------------------------|
| `CLOUD`   | AWS, GCP, Azure, DigitalOcean, Cloudflare, etc|
|-----------------------------------------------------------|
| `HOSTING` | VPS, dedicated servers, datacenters           |
|-----------------------------------------------------------|
| `ISP`     | Residential / commercial ISP addresses        |
|-----------------------------------------------------------|
| `SAFE`    | Known clean residential traffic               |
|-----------------------------------------------------------|
| `LOCAL`   | Private network address                       |
|-----------------------------------------------------------|
| `UNKNOWN` | Could not classify                            |
|-----------------------------------------------------------|




---

## Linux Capabilities & Alias Setup

For full functionality on Linux (raw socket access, nmap scanning), grant capabilities
instead of running as root:

```bash
# Grant raw network capabilities to Python
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/python3

# Grant capabilities to nmap
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service,cap_dac_override+eip /usr/bin/nmap

# Add a sauron alias (adjust path to match your install)
echo "alias sauron='sudo /home/$USER/Documents/programs/sauron/venv/bin/python /home/$USER/Documents/programs/sauron/sauron.py'" >> ~/.bashrc
source ~/.bashrc

# Then launch with:
sauron
```

---

## Troubleshooting

### Live Feed Not Showing Data

---

#### Windows — feed empty / "log found but not readable"

Dropped-packet logging is usually already enabled, but `pfirewall.log` is owned
by `SYSTEM` and unreadable by a normal user, so the feed stays blank and shows
the reason. Grant read access in an **Administrator** PowerShell, then relaunch:

```powershell
$log = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
icacls $log /grant "$($env:USERNAME):(R)"
```

Verify logging is on with `netsh advfirewall show allprofiles logging`
(`LogDroppedConnections` should be `Enable`). Or simply run Sauron from an
Administrator terminal. See [Firewall Logging Setup](#firewall-logging-setup).

---

#### Arch Linux / systemd systems

Arch does not write UFW logs to `/var/log/ufw.log` by default. Instead, rsyslog
routes them to `/var/log/syslog`. The dashboard auto-detects this, but the file
may not be readable by your user.

**Find where UFW logs are going:**
```bash
sudo grep -r "UFW BLOCK" /var/log/ 2>/dev/null | head -3
```

**Check if the log file is readable:**
```bash
ls -la /var/log/syslog
```
- `-rw-r--r--` → you are fine
- `-rw-r-----` (root/adm only) → fix it:

```bash
# Option 1: open permissions
sudo chmod o+r /var/log/syslog

# Option 2: add yourself to the log group
sudo usermod -aG adm $USER
newgrp adm
```

**Make sure rsyslog is running:**
```bash
systemctl status rsyslog

# If not installed:
sudo pacman -S rsyslog
sudo systemctl enable --now rsyslog
```

**Make sure UFW logging is enabled:**
```bash
sudo ufw logging on
sudo ufw status verbose
# Output should show "Logging: on"
```

---

#### Ubuntu / Debian / Kali

UFW logs directly to `/var/log/ufw.log`. If the feed is empty:

```bash
sudo ufw logging on
sudo ufw reload
tail -f /var/log/ufw.log
```

The `tail` command lets you verify logs are flowing in real time before
launching the dashboard.

---

### Feed Only Shows Local IPs (192.168.x.x)

If your feed shows only local network blocks like `192.168.0.1` hitting
`224.0.0.251`, that is normal and expected — those are IGMP multicast
packets from devices on your LAN being blocked by UFW. It means the
firewall is active and logging correctly. External attack traffic will
appear once your machine receives probes from the public internet.

---

### Other Issues

**IDS panel doesn't appear**
→ Make sure `self.ids_panel_state = 0` is set in `Dashboard.__init__`. See IDS toggle cycle above.

**`blessed` or `psutil` not found**
→ Run `pip3 install psutil blessed --break-system-packages`

**journalctl permission denied**
```bash
sudo usermod -aG systemd-journal $USER
# then log out and back in
```

**Dashboard shows no live data at all**
-> Enable UFW logging (`sudo ufw logging on`) or ensure journalctl has read permissions.

---

## License

MIT: do whatever you want, just don't use it for evil doe.

---

*"I see you. -Sauron"*
# Educational/Research Purposes Only
