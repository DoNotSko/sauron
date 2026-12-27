import os
import sys
import math
import time
import socket
import threading
import subprocess
import uuid
from pathlib import Path

from blessed import Terminal

from frontend.globe                 import Globe
from frontend.icons                 import DEATH_STAR_STATIC
from variables.nodeinfo.firewall    import FirewallLogParser
from variables.nodeinfo.system_info import get_system_info
from modes.netscan                  import net_scan_panel
from modes.IDS                      import ids_panel
from modes.ip_scan                  import mass_ip_scanner
from variables.poisons.ARP          import arp_p, arp_poison
from frontend.constants             import VERSION, RESET, rgb, rgb_bg

ACCENT, PAPER, DIM, FAINT, OK, WARN, BAD = 0, 1, 2, 3, 4, 5, 6


class Dashboard:
    THEMES = {
        "matrix":   {"name": "Matrix",   "globe": "bright_green",   "feed": "bright_yellow", "stats": "bright_cyan"},
        "amber":    {"name": "Amber",    "globe": "bright_red",     "feed": "bright_red",    "stats": "red"},
        "nord":     {"name": "Nord",     "globe": "bright_cyan",    "feed": "bright_blue",   "stats": "bright_cyan"},
        "dracula":  {"name": "Dracula",  "globe": "bright_magenta", "feed": "bright_magenta","stats": "magenta"},
        "mono":     {"name": "Mono",     "globe": "bright_white",   "feed": "bright_white",  "stats": "white"},
        "rainbow":  {"name": "Rainbow",  "globe": "bright_green",   "feed": "bright_magenta","stats": "bright_cyan",    "rainbow":  True},
        "skittles": {"name": "Skittles", "globe": "bright_green",   "feed": "bright_yellow", "stats": "bright_magenta", "skittles": True},
    }

    _RGB = {
        "bright_green":   (0,   255, 65),  "green":          (0,   150, 40),
        "bright_yellow":  (255, 255, 0),   "yellow":         (255, 176, 0),
        "bright_cyan":    (0,   255, 255), "cyan":           (0,   191, 255),
        "bright_magenta": (255, 0,   255), "magenta":        (255, 0,   255),
        "bright_blue":    (100, 149, 237), "blue":           (0,   0,   255),
        "bright_white":   (255, 255, 255), "white":          (200, 200, 200),
        "bright_red":     (255, 0,   0),   "red":            (255, 0,   0),
        "orange":         (255, 165, 0),   "purple":         (138, 43,  226),
        "paper":          (236, 238, 239), "dim":            (143, 148, 152),
        "faint":          (68,  72,  75),  "ok":             (80,  200, 120),
        "warn":           (230, 200, 80),  "bad":            (235, 90,  90),
    }

    _RAINBOW  = [(255,0,0), (255,127,0), (255,255,0), (0,255,0), (0,191,255), (138,43,226), (255,0,255)]

    _SKITTLES = [
        (255,0,0),   (255,69,0),   (255,127,0), (255,165,0),
        (255,215,0), (255,255,0),  (173,255,47),(0,255,0),
        (0,255,127), (0,206,209),  (0,191,255), (0,0,255),
        (138,43,226),(148,0,211),  (255,0,255), (255,20,147),
    ]

    def __init__(self, rotation_period=50, theme="matrix", log_path=None):
        self.term                = Terminal()
        self.rotation_period     = rotation_period
        self.start_time          = time.time()
        self.theme_names         = list(self.THEMES)
        tidx                     = self.theme_names.index(theme) if theme in self.THEMES else 0
        self.current_theme_index = tidx
        self.theme               = self.THEMES[self.theme_names[tidx]]

        # UI state
        self.paused                 = False
        self.pause_rotation         = 0.0
        self.show_legend            = False
        self.lighting               = False
        self.plus_mode              = False
        self.death_star_mode        = False
        self.show_attack_details    = False
        self.operator_mode          = False

        self.netscan_mode           = False
        self.netscan_panel_open     = False
        self.ids_mode               = False
        self.arp_posion_mode        = False
        self.mass_mode              = False
        self.ids_panel_open         = False
        self.ip_scan_mode           = False
        self.ip_scan_panel_open     = False

        self.running                = True
        self.globe                  = None

        self.ids_panel_state        = 0
        self.arp_poison_panel_state = 0
        self.ip_scan_state          = 0

        # ARP input state
        self.arp_input_mode         = False
        self.arp_input_buffer       = ""

        # IP Scan input state
        self.ip_input_mode          = False
        self.ip_input_buffer        = ""

        self.netscan_input_mode   = False
        self.netscan_input_buffer = ""

        self.mass_input_mode      = False
        self.mass_input_buffer    = ""

        # System info cache
        self.sys_info_cache         = None
        self.sys_info_os            = None
        self.sys_info_last_upd      = 0
        self.sys_info_interval      = 2.0

        # Firewall parser
        self.log_parser    = FirewallLogParser(log_path)
        self.log_error     = None
        self.use_real_logs = self._verify_firewall_logging_active()

        # Test locations
        self.test_locations = [
            (40.7128,  -74.0060, "NYC"),
            (51.5074,   -0.1278, "LON"),
            (35.6762,  139.6503, "TYO"),
            (-33.8688, 151.2093, "SYD"),
        ]

        # Panel references
        self.netscan                          = net_scan_panel
        self.ids_panel                        = ids_panel
        self.mass_scanner                     = mass_ip_scanner
        self.arp_poison_panel                 = arp_p
        self.arp_poison_mode                  = arp_poison

        self.ids_panel.stop_requested         = False
        self.ids_panel.scanning               = False
        self.ids_mode                         = False

        self.arp_poison_panel.active          = False
        self.arp_poison_panel.inactive        = False
        self.arp_poison_panel.input_ready     = False
        self.arp_poison_panel.selected_iface  = None

        # MassIPScanner manages its own state via .scanning / .scan_done


    # ── Firewall log verification ─────────────────────────────────────────────

    def _verify_firewall_logging_active(self):
        path = self.log_parser.log_path

        if path == "journalctl":
            try:
                r = subprocess.run(["journalctl", "-k", "-n", "1", "--no-pager"],
                                   capture_output=True, timeout=3)
                return r.returncode == 0
            except Exception:
                return False

        path = Path(path)
        try:
            exists = path.exists()
        except PermissionError:
            self.log_error = "permission"
            return False

        if not exists:
            self.log_error = "not_found"
            return False

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                f.read(1)
        except PermissionError:
            self.log_error = "permission"
            return False
        except Exception:
            pass

        try:
            st  = path.stat()
            age = time.time() - st.st_mtime

            if st.st_size == 0:
                self.log_error = "empty"
                return False
            if age < 604800:
                return True

            for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines()[:50]:
                ln = ln.strip()
                if ln.startswith(("#Fields:", "#Software:")):
                    return True
                if not ln or ln.startswith("#"):
                    continue
                if len(ln.split()) >= 8:
                    return True

            self.log_error = "stale"
            return False
        except Exception:
            return False


    # ── Theme helpers ─────────────────────────────────────────────────────────

    def cycle_theme(self):
        self.current_theme_index = (self.current_theme_index + 1) % len(self.theme_names)
        self.theme = self.THEMES[self.theme_names[self.current_theme_index]]

    def get_rotation(self):
        if self.paused:
            return self.pause_rotation
        return -(time.time() - self.start_time) / self.rotation_period * 2 * math.pi

    def get_color(self, color_name, color_idx=0, dim=False):
        if color_idx > 0:
            palette = self._SKITTLES if self.theme.get("skittles") else self._RAINBOW
            r, g, b = palette[(color_idx - 1) % len(palette)]
        else:
            r, g, b = self._RGB.get(color_name, (255, 255, 255))

        if dim:
            r, g, b = int(r * .6), int(g * .6), int(b * .6)

        code = rgb(r, g, b)
        return lambda text: code + str(text) + RESET


    # ── Death Star renderer ───────────────────────────────────────────────────

    def render_death_star(self, width, height, rotation, rainbow_mode=False, skittles_mode=False):
        screen = [[(" ", 0, False)] * width for _ in range(height)]
        art    = DEATH_STAR_STATIC
        sh, sw = len(art), max((len(l) for l in art), default=0)

        if not sh or not sw:
            return screen

        radius = max(1.0, min(width / 2.5, height * 2.0 / 2.5))
        scale  = (radius * 2 * 0.65) / sh
        th, tw = int(sh * scale), int(sw * scale)
        sy0    = (height - th) // 2
        sx0    = (width  - tw) // 2

        for ry in range(th):
            if sy0 + ry >= height:
                break
            src_y = int(ry / scale)
            if src_y >= sh:
                continue
            line = art[src_y]

            for rx in range(tw):
                if sx0 + rx >= width:
                    break
                src_x = int(rx / scale)
                ch    = line[src_x] if src_x < len(line) else " "
                if ch == " ":
                    continue

                fx, fy = sx0 + rx, sy0 + ry
                cidx   = 0
                if rainbow_mode:
                    cidx = ((fx + fy) % 7) + 1
                elif skittles_mode:
                    h    = (((fx*2654435761) ^ (fy*2246822519) ^ ((fx^fy)*3266489917)) & 0xFFFFFFFF)
                    cidx = (h % 16) + 1

                screen[fy][fx] = (ch, cidx, self.lighting)

        return screen


    # ── Panel row renderer ────────────────────────────────────────────────────

    def _render_rows(self, width, height, rows):
        screen  = [[(" ", ACCENT, False)] * width for _ in range(height)]
        start_y = max(1, (height - len(rows)) // 2)
        for i, segs in enumerate(rows):
            y = start_y + i
            if y >= height - 1:
                break
            x = 3
            for text, role in segs:
                for ch in str(text):
                    if 2 <= x < width - 2:
                        screen[y][x] = (ch, role, False)
                    x += 1
        return screen

    def _rule(self, width):
        return [("─" * (width - 6), FAINT)]


    # ── Operator panel ────────────────────────────────────────────────────────

    def render_operator_panel(self, width, height):
        conns = self.log_parser.get_connections()
        tcp   = sum(1 for c in conns if getattr(c, "protocol", "") == "TCP")
        udp   = sum(1 for c in conns if getattr(c, "protocol", "") == "UDP")

        threat_map = {"SAFE": 0, "ISP": 0, "CLOUD": 0, "HOSTING": 0, "LOCAL": 0, "UNKNOWN": 0}
        for c in conns:
            t = getattr(c, "threat", "UNKNOWN")
            threat_map[t] = threat_map.get(t, 0) + 1

        ip_cnt, port_cnt = {}, {}
        for c in conns:
            ip   = getattr(c, "ip",   "?")
            port = getattr(c, "port", "?")
            ip_cnt[ip]     = ip_cnt.get(ip,     0) + 1
            port_cnt[port] = port_cnt.get(port, 0) + 1

        top_ips   = sorted(ip_cnt.items(),   key=lambda x: -x[1])[:5]
        top_ports = sorted(port_cnt.items(), key=lambda x: -x[1])[:5]
        scan_cnt  = sum(1 for c in conns if "SCAN" in getattr(c, "attack_type", ""))

        trole = {"SAFE": OK, "ISP": OK, "CLOUD": WARN, "HOSTING": BAD, "UNKNOWN": BAD, "LOCAL": DIM}

        rows = [
            [("Connections", DIM)],
            [("  Total ", DIM), (len(conns), PAPER), ("   TCP ", DIM), (tcp, PAPER), ("   UDP ", DIM), (udp, PAPER)],
            [("  Scans ", DIM), (scan_cnt, WARN if scan_cnt else PAPER)],
            [],
            [("Threat breakdown", DIM)],
            *[[(f"  {k:<9}", DIM), (v, trole.get(k, PAPER))] for k, v in threat_map.items()],
            [],
            [("Top sources", DIM)],
        ]
        rows += ([[(f"  {ip:<18}", PAPER), (cnt, DIM)] for ip, cnt in top_ips] or [[("  None", FAINT)]])
        rows += [[], [("Top ports", DIM)]]
        for port, cnt in top_ports:
            svc = next((getattr(c, "service", "?") for c in conns if getattr(c, "port", "") == port), "?")
            rows.append([(f"  :{port:<6}", PAPER), (f"{svc:<11}", DIM), (cnt, PAPER)])
        if not top_ports:
            rows.append([("  None", FAINT)])
        rows += [[], [("[O] Back to Globe", FAINT)]]

        return self._render_rows(width, height, rows)


    # ── Net-scan panel ────────────────────────────────────────────────────────

    def render_netscan_panel(self, width, height):
        with self.netscan._lock:
            results = list(self.netscan.results)

        if self.netscan.scanning:
            status, srole = "Scanning…", ACCENT
        elif self.netscan.scan_done:
            status, srole = f"Done · {len(results)} host(s)", OK
        else:
            status, srole = "Ready", DIM

        iface_label = ("Selecting…" if self.netscan_input_mode
                       else (self.netscan.selected_iface or "Auto"))

        rows = [
            [("Interface  ", DIM), (iface_label, PAPER)],
            [("Range      ", DIM), (self.netscan.scan_range or "—", PAPER)],
            [("Status     ", DIM), (status, srole)],
            self._rule(width),
        ]

        if self.netscan_input_mode:
            rows.append([("Select interface to scan", DIM)])
            ifaces = list(self.netscan.ifaces)
            if ifaces:
                for i, iface in enumerate(ifaces, 1):
                    rows.append([(f"  {i}  ", ACCENT), (iface, PAPER)])
            else:
                rows.append([("  No IPv4 interface — type a subnet base", FAINT)])
            rows.append([("  › ", DIM), (self.netscan_input_buffer + "█", PAPER)])
            rows.append([("[Enter] Scan    [Esc] Cancel", FAINT)])
        else:
            rows.append([(f"{'IP':<16}{'Hostname':<20}{'Ports'}", DIM)])
            max_rows = height - len(rows) - 6
            if not results:
                rows.append([("Scanning…" if self.netscan.scanning else "No results — press S to pick an interface", FAINT)])
            else:
                for r in results[-max(1, max_rows):]:
                    ports_str = ",".join(str(p) for p in r["ports"]) if r["ports"] else "none"
                    host      = (r["hostname"][:18] if r["hostname"] else "—")
                    rows.append([(f"{r['ip']:<16}", PAPER), (f"{host:<20}", DIM),
                                 (ports_str, OK if r["ports"] else FAINT)])

        rows += [[], [("[S] Rescan   [O] Operator   [Q] Quit", FAINT)]]
        return self._render_rows(width, height, rows)


    def _open_netscan_picker(self):
        self.netscan.refresh_interfaces()
        self.netscan_input_mode   = True
        self.netscan_input_buffer = ""

    def _open_mass_picker(self):
        self.mass_input_mode   = True
        self.mass_input_buffer = ""


    # ── IDS panel ─────────────────────────────────────────────────────────────

    def render_ids_panel(self, width, height):
        if self.ids_panel.scanning:
            status, srole = "Monitoring…", ACCENT
        elif self.ids_panel.scan_complete:
            status, srole = "Terminated", BAD
        else:
            status, srole = "Standby", DIM

        alerts = self.ids_panel.alerts if hasattr(self.ids_panel, "alerts") else []

        rows = [
            [("Subnet     ", DIM), (self.ids_panel.subnet or "Auto-detect", PAPER)],
            [("Status     ", DIM), (status, srole)],
            [("Devices    ", DIM), (len(self.ids_panel.current_devices), PAPER)],
            [("Alerts     ", DIM), (len(alerts), WARN if alerts else PAPER)],
            self._rule(width),
        ]

        max_rows = height - len(rows) - 6
        if alerts:
            for a in alerts[-max(1, max_rows):]:
                line  = a.split(chr(10))[0]
                arole = BAD if "[X]" in line else WARN if "[!]" in line else OK if "[+]" in line else PAPER
                clean = line.replace("[!]", "").replace("[+]", "").replace("[X]", "").strip()
                rows.append([("● ", arole), (clean, PAPER)])
        else:
            rows.append([("Waiting for results…" if self.ids_panel.scanning else "No alerts yet", FAINT)])

        rows += [[], [("[I] Start/Stop   [O] Operator   [Q] Quit", FAINT)]]
        return self._render_rows(width, height, rows)


    # ── ARP Poison panel ──────────────────────────────────────────────────────

    def render_arp_poison_panel(self, width, height):
        if self.arp_poison_panel.active:
            status, srole = "Poisoning ARP cache…", BAD
        elif self.arp_poison_panel.inactive:
            status, srole = "Disengaged", DIM
        else:
            status, srole = "Payload armed", WARN

        selected = getattr(self.arp_poison_panel, "target_ip", None) or "None selected"

        rows = [
            [("Router     ", DIM), (self.arp_poison_panel.router_ip or "Auto-detect", PAPER)],
            [("Status     ", DIM), (status, srole)],
            [("Target     ", DIM), (selected, PAPER)],
            self._rule(width),
        ]

        if self.arp_input_mode:
            rows.append([("Select network interface", DIM)])
            for i, iface in enumerate(self.arp_poison_panel.ifaces, 1):
                rows.append([(f"  {i}  ", ACCENT), (str(iface), PAPER)])
            rows.append([("  › ", DIM), (self.arp_input_buffer + "█", PAPER)])
            rows.append([("[Enter] Select    [Esc] Cancel", FAINT)])
        else:
            response = getattr(self.arp_poison_panel, "response", [])
            if isinstance(response, dict):
                response = list(response.values())
            max_rows = height - len(rows) - 6
            if response:
                for a in response[-max(1, max_rows):]:
                    rows.append([("● ", OK), (str(a).split(chr(10))[0], PAPER)])
            else:
                rows.append([("Deploying payload…" if self.arp_poison_panel.active else "No response yet", FAINT)])

        rows += [[], [("[X] Start/Stop   [O] Operator   [Q] Quit", FAINT)]]
        return self._render_rows(width, height, rows)


    # ── Mass IP panel ─────────────────────────────────────────────────────────

    def render_mass_panel(self, width, height):
        st = self.mass_scanner.status

        if self.mass_input_mode:
            status, srole = "Awaiting target blocks", WARN
        elif self.mass_scanner.scanning:
            status, srole = "Scanning…", ACCENT
        elif self.mass_scanner.scan_done:
            status, srole = f"Done · {len(st['Found'])} hit(s)", OK
        else:
            status, srole = "Standby", DIM

        target = self.mass_scanner.country or "Random public IPv4"

        rows = [
            [("Target     ", DIM), (target, PAPER)],
            [("Status     ", DIM), (status, srole)],
            [("Scanned    ", DIM), (st["Scanned"], PAPER), ("   Online ", DIM),
             (st["Online"], OK), ("   Errors ", DIM), (st["Errors"], DIM)],
            self._rule(width),
        ]

        if self.mass_input_mode:
            rows.append([("Select a country, or enter CIDR block(s)", DIM)])
            rows.append([("Country:  ", FAINT), ("US RU CN GB DE IR BR NL …", PAPER), ("  (ISO code)", FAINT)])
            rows.append([("CIDR:     ", FAINT), ("10.0.0.0/8   192.0.2.0/24,198.51.100.0/24", PAPER)])
            rows.append([("Blank = random public IPv4", FAINT)])
            rows.append([("  › ", DIM), (self.mass_input_buffer + "█", PAPER)])
            rows.append([("[Enter] Start    [Esc] Cancel", FAINT)])
        else:
            rows.append([(f"{'IP':<18}{'Port'}", DIM)])
            found    = st["Found"]
            max_rows = height - len(rows) - 6
            if found:
                for ip, port in found[-max(1, max_rows):]:
                    rows.append([(f"{ip:<18}", PAPER), (f":{port}", ACCENT)])
            else:
                rows.append([("Scanning…" if self.mass_scanner.scanning else "No hits yet", FAINT)])

        rows += [[], [("[M] Start/Stop   [O] Operator   [Q] Quit", FAINT)]]
        return self._render_rows(width, height, rows)


    # ── Analysis helpers ──────────────────────────────────────────────────────

    def analyze_ip_type(self, ip):
        for prefix, type_, meaning, threat in [
            ("fe80:",    "IPv6 Link-Local",   "Device on local network",          "Safe"),
            ("ff02:",    "IPv6 Multicast",    "Broadcast to local devices",       "Safe"),
            ("::1",      "IPv6 Localhost",    "Your own computer (loopback)",     "Safe"),
            ("fc00:",    "IPv6 Unique Local", "Private IPv6 (like 192.168.x.x)", "Safe"),
            ("fd00:",    "IPv6 Unique Local", "Private IPv6 (like 192.168.x.x)", "Safe"),
            ("10.",      "IPv4 Private",      "Home/office network device",       "Safe"),
            ("192.168.", "IPv4 Private",      "Home/office network device",       "Safe"),
            ("172.16.",  "IPv4 Private",      "Home/office network device",       "Safe"),
            ("127.",     "IPv4 Localhost",    "Your own computer",                "Safe"),
        ]:
            if ip.startswith(prefix):
                return {"type": type_, "meaning": meaning, "threat": threat}

        return {"type": "Public Internet IP", "meaning": "External device from the internet",
                "threat": "Depends on activity"}


    # ── IP scanner panel ──────────────────────────────────────────────────────

    def render_ip_scan_panel(self, width, height):
        screen = [[(" ", 0, False)] * width for _ in range(height)]
        p      = self.ip_scan_panel
        inner  = width - 4
        pad_x  = 2

        if p and p.scanning:
            status = "SCANNING..."
        elif p and p.scan_done:
            status = "COMPLETE"
        else:
            status = "READY"

        sep  = "═" * inner
        dash = "─" * inner

        lines = [
            sep,
            "IP SCANNER".center(inner),
            sep,
            f"  Status   : {status}",
            dash,
        ]
        # ── country selection ───────────────────────────────────────────────
        if self.ip_country_mode:
            if not self.ip_country_options:
                lines += [" No countries loaded.", " Press ESC to cancel."]
            else:
                country = self.ip_country_options[self.ip_country_index]
                lines += [
                    " Select country (Left/Right):",
                    f" > {country}",
                    " ENTER to choose | ESC to cancel",
                ]

        # ── thread count prompt ───────────────────────────────────────────────
        elif self.ip_input_mode == "ip_threads":
            lines += [
                "  Enter thread count (default 250):",
                f"  > {self.ip_input_buffer}█",
                "",
                "  ENTER to start  |  ESC to cancel",
            ]

        # ── live scan view ────────────────────────────────────────────────────
        elif p and (p.scanning or p.scan_done):
            scanned  = getattr(p, "scanned_ips",   0)
            online   = getattr(p, "online_ips",    0)
            errors   = getattr(p, "errors",        0)
            threads  = getattr(p, "threads",       0)
            hit_rate = f"{(online / scanned * 100):.3f}%" if scanned > 0 else "0.000%"
            blocks   = getattr(p, "scanned_blocks",0)

            lines += [
                f"  Scanned  : {scanned:,}",
                f"  Online   : {online:,}",
                f"  Hit Rate : {hit_rate}",
                f"  Offline  : {errors:,}",
                f"  Threads  : {threads}",
                f"  Blocks   : {blocks}",
                dash,
            ]
            
            # live IP feed — fills all remaining rows
            found       = getattr(p, "found", [])
            header_rows = len(lines)
            footer_rows = 3                              # dash + controls + sep
            feed_rows   = max(1, height - header_rows - footer_rows)
            visible     = found[-feed_rows:]

            if visible:
                for ip, port in visible:
                    lines.append(f"  [+] {ip} ───> {port}"[:inner])
            else:
                dots = "." * (int(time.time() * 2) % 4)
                lines.append(f"  Waiting for hits{dots}")

        # ── idle ──────────────────────────────────────────────────────────────
        else:
            lines += [
                "  Press [M] again to start scan" if p
                else "  IP Scan module not configured correctly"
            ]

        lines += [
            dash,
            "  [M] New scan   [X] Close   [Q] Quit",
            sep,
        ]

        start_y = max(0, (height - len(lines)) // 2)
        for i, line in enumerate(lines):
            y = start_y + i
            if y >= height:
                break
            self._write_line(screen, y, pad_x, line[:inner], width)

        return screen

    def _write_line(self, screen, y, x0, text, width):
        for j, ch in enumerate(text):
            if x0 + j < width:
                screen[y][x0 + j] = (ch, 0, False)

    # ── Main render ───────────────────────────────────────────────────────────

    def render(self):
        globe_w = int(self.term.width * 0.65)
        globe_h = self.term.height - 2

        if self.globe is None or self.globe.width != globe_w or self.globe.height != globe_h:
            print(self.term.home + self.term.clear, end="", flush=True)
            self.globe = Globe(globe_w, globe_h)
            for lat, lon, lbl in self.test_locations:
                self.globe.add_attack(lat, lon, lbl)

        rotation = self.get_rotation()
        rainbow  = self.theme.get("rainbow",  False)
        skittles = self.theme.get("skittles", False)

        if self.netscan_mode:
            globe_screen = self.render_netscan_panel(globe_w, globe_h)
            title        = " Net Scan "
        elif self.operator_mode:
            globe_screen = self.render_operator_panel(globe_w, globe_h)
            title        = " Operator Mode "
        elif self.death_star_mode:
            globe_screen = self.render_death_star(globe_w, globe_h, rotation, rainbow, skittles)
            title        = " Death Star "
        elif self.ids_mode:
            globe_screen = self.render_ids_panel(globe_w, globe_h)
            title        = "Intrusion Detection System"
        elif self.arp_posion_mode:
            globe_screen = self.render_arp_poison_panel(globe_w, globe_h)
            title        = "ARP Cache Poison"
        elif self.mass_mode:
            globe_screen = self.render_mass_panel(globe_w, globe_h)
            title        = " Mass IP Scanner "
        else:
            self.globe.lighting  = self.lighting
            self.globe.plus_mode = self.plus_mode
            globe_screen = self.globe.render(rotation, rainbow, skittles)
            title        = " Attack Globe "

        base = self._RGB.get(self.theme["globe"], (0, 255, 65))

        def _mk(r, g, b):
            code = rgb(max(0, min(255, r)), max(0, min(255, g)), max(0, min(255, b)))
            return lambda s: code + str(s) + RESET

        def _shade(f):
            return _mk(int(base[0] * f), int(base[1] * f), int(base[2] * f))

        def _lift(f):
            return _mk(int(base[0] + (255 - base[0]) * f),
                       int(base[1] + (255 - base[1]) * f),
                       int(base[2] + (255 - base[2]) * f))

        accent = self.get_color(self.theme["globe"])
        paper  = _lift(0.62)
        dim    = _shade(0.66)
        faint  = _shade(0.34)

        def box_top(w, ttl):
            t    = f" {ttl} "
            fill = max(0, w - len(t) - 3)
            return faint("╭─") + dim(t) + faint("─" * fill + "╮")

        out = ["\033[?25l", self.term.home]

        out.append(self.term.move(0, 0) + box_top(globe_w, title.strip()))

        for y in range(1, globe_h + 1):
            out.append(self.term.move(y, 0)           + faint("│"))
            out.append(self.term.move(y, globe_w - 1) + faint("│"))

        gc     = self.get_color(self.theme["globe"])
        gc_dim = self.get_color(self.theme["globe"], dim=True)

        panel_mode = (self.netscan_mode or self.operator_mode or self.ids_mode
                      or self.arp_posion_mode or self.mass_mode)
        role_map   = {ACCENT: accent, PAPER: paper, DIM: dim, FAINT: faint,
                      OK: self.get_color("ok"), WARN: self.get_color("warn"),
                      BAD: self.get_color("bad")}

        for y, row in enumerate(globe_screen):
            line = []
            for x in range(min(len(row), globe_w - 2)):
                ch, cidx, shaded = row[x]
                if ch == " ":
                    line.append(" ")
                    continue

                if panel_mode:
                    col = role_map.get(cidx, accent)
                elif rainbow or skittles:
                    col = self.get_color("", cidx, dim=shaded)
                elif shaded:
                    col = gc_dim
                else:
                    col = gc

                line.append(col(ch))

            if line:
                out.append(self.term.move(y + 1, 1) + "".join(line))

        out.append(self.term.move(globe_h + 1, 0) +
                   faint("╰" + "─" * (globe_w - 2) + "╯"))

        # ── Right panel: Live Feed ────────────────────────────────────────────
        feed_x = globe_w + 2
        feed_w = max(20, self.term.width - feed_x - 1)
        feed_h = self.term.height // 2 - 2

        for y in range(1, feed_h):
            out.append(self.term.move(y, feed_x + 1) + " " * (feed_w - 2))

        out.append(self.term.move(0, feed_x) + box_top(feed_w, "Live Feed"))
        out.append(self.term.move(feed_h, feed_x) + faint("╰" + "─" * (feed_w - 2) + "╯"))
        for y in range(1, feed_h):
            out.append(self.term.move(y, feed_x)              + faint("│"))
            out.append(self.term.move(y, feed_x + feed_w - 1) + faint("│"))

        cw = feed_w - 3

        def threat_col(t):
            return (self.get_color("ok")   if t in ("SAFE", "ISP") else
                    self.get_color("warn") if t == "CLOUD"          else
                    self.get_color("bad")  if t in ("HOSTING", "UNKNOWN") else
                    paper)

        show_ip     = cw >= 26
        show_port   = cw >= 33
        show_cc     = cw >= 36
        show_threat = cw >= 44

        hdr = "  " + f"{'Time':<8}"
        if show_ip:     hdr += " " + f"{'Source':<15}"
        if show_port:   hdr += " " + f"{'Port':<6}"
        if show_cc:     hdr += " " + f"{'CC':<2}"
        if show_threat: hdr += " " + f"{'Threat':<7}"
        out.append(self.term.move(1, feed_x + 1) + dim(hdr[:cw]))

        conns = self.log_parser.get_connections()[-feed_h:]

        if not conns:
            reason = {
                "permission": "Log found but not readable - run as admin (see README)",
                "not_found":  "No firewall log - enable logging (see README)",
                "empty":      "Firewall log empty - waiting for drops",
                "stale":      "Firewall log inactive - re-enable logging",
            }.get(self.log_error,
                  "Monitoring - waiting for blocked traffic" if self.use_real_logs
                  else "No live log - see README to enable")
            out.append(self.term.move(3, feed_x + 1) + dim(reason[:cw]))
            out.append(self.term.move(5, feed_x + 1) +
                       faint(f"Last check {time.strftime('%H:%M:%S')}"[:cw]))

        row_y = 2
        for conn in conns:
            if row_y >= feed_h - 1:
                break

            t      = getattr(conn, "threat", "UNKNOWN")
            tcol   = threat_col(t)
            ts     = getattr(conn, "timestamp", "")
            time_s = ts.split()[-1][:8] if ts.split() else "--------"
            ip_s   = getattr(conn, "ip", "?")[:15]
            port_s = f":{getattr(conn, 'port', '?')}"[:6]
            cc_s   = getattr(conn, "country", "??")[:2]

            seg = [tcol("●") + " " + dim(f"{time_s:<8}")]
            if show_ip:     seg.append(" " + paper(f"{ip_s:<15}"))
            if show_port:   seg.append(" " + paper(f"{port_s:<6}"))
            if show_cc:     seg.append(" " + dim(f"{cc_s:<2}"))
            if show_threat: seg.append(" " + tcol(f"{t:<7}"))
            out.append(self.term.move(row_y, feed_x + 1) + "".join(seg))
            row_y += 1

        # ── Right panel: Stats ────────────────────────────────────────────────
        stats_y = feed_h + 1

        for y in range(stats_y + 1, self.term.height - 1):
            out.append(self.term.move(y, feed_x + 1) + " " * (feed_w - 2))

        out.append(self.term.move(stats_y, feed_x) + box_top(feed_w, "System"))
        for y in range(stats_y + 1, self.term.height - 1):
            out.append(self.term.move(y, feed_x)              + faint("│"))
            out.append(self.term.move(y, feed_x + feed_w - 1) + faint("│"))
        out.append(self.term.move(self.term.height - 1, feed_x) +
                   faint("╰" + "─" * (feed_w - 2) + "╯"))

        sys_info = self.sys_info_cache or {}
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
            mac      = ":".join(f"{(uuid.getnode() >> (8*i)) & 0xff:02x}" for i in range(5, -1, -1))
        except Exception:
            local_ip = mac = "Unknown"

        user = os.environ.get("USERNAME", os.environ.get("USER", "user"))
        sys_info["System IP"] = local_ip
        sys_info["MAC Addr"]  = mac

        keys = ["System IP", "MAC Addr", "OS", "Kernel", "Architecture", "BIOS",
                "Host", "Network", "Terminal", "Resolution", "Motherboard",
                "CPU", "CPU Load", "CPU Temp", "GPU", "RAM", "Disk", "Uptime"]
        if sys_info.get("Battery"):
            keys.append("Battery")

        row     = stats_y + 1
        uh      = f"{user}@{sys_info.get('Host', '?')}"[:feed_w - 3]
        label_w = 12

        out.append(self.term.move(row,     feed_x + 1) + accent(uh))
        out.append(self.term.move(row + 1, feed_x + 1) + faint("─" * len(uh)))

        for i, key in enumerate(keys):
            if row + 2 + i >= self.term.height - 3:
                break
            val  = sys_info.get(key, "N/A")
            maxv = max(3, feed_w - 3 - label_w - 1)
            if len(val) > maxv:
                val = val[:maxv - 1] + "…"
            out.append(self.term.move(row + 2 + i, feed_x + 1) +
                       dim(f"{key[:label_w]:<{label_w}} ") + paper(val))

        # Status bar
        running = not self.paused
        dotcol  = accent if running else self.get_color("bad")
        label   = "Running" if running else "Paused"
        hint    = "   ·   [C] Legend"
        ver_txt = f"v{VERSION}"
        left    = dotcol("● ") + paper(label) + dim(hint)
        pad_w   = (feed_w - 3) - 2 - len(label) - len(hint) - len(ver_txt)
        tail    = (" " * pad_w) + faint(ver_txt) if pad_w >= 1 else ""

        out.append(self.term.move(self.term.height - 2, feed_x + 1) + left + tail)

        # ── Legend bar ────────────────────────────────────────────────────────
        legend_y = globe_h - 1
        if self.show_legend:
            legend = ("Space Pause   ·   A Details   ·   C Legend   ·   D DeathStar   ·   "
                      "I IDS   ·   L Light   ·   M MassIP   ·   P Plus   ·   S NetScan   ·   "
                      "T Theme   ·   O Operator   ·   X Poison   ·   Q Quit")
            out.append(self.term.move(legend_y, 1) +
                       dim(legend[:globe_w - 2].center(globe_w - 2)))
        else:
            out.append(self.term.move(legend_y, 1) + " " * (globe_w - 2))

        # Attack detail overlay
        if self.show_attack_details:
            all_c = self.log_parser.get_connections()
            if all_c:
                latest = all_c[-1]
                pw     = min(feed_w - 4, 50)
                px, py = feed_x + 2, 2
                pc     = self.term.bright_cyan

                for cy2 in range(py, py + 16):
                    out.append(self.term.move(cy2, px) + self.term.on_black + " " * pw + RESET)

                out.append(self.term.move(py, px) +
                           self.term.on_black +
                           pc("┌─ Attack Details " + "─" * (pw - 19) + "┐") + RESET)

                details = [
                    f"IP: {latest.ip}",
                    (f"Location: {getattr(latest,'city','?')}, "
                     f"{getattr(latest,'country_full','?')} ({getattr(latest,'country','??')})"),
                    f"ISP: {getattr(latest,'isp','?')}", "",
                    f"Port: {latest.port} ({getattr(latest,'service','?')})",
                    f"Protocol: {latest.protocol}",
                    f"Time: {getattr(latest,'timestamp','?')}", "",
                    f"Threat: {getattr(latest,'threat','?')}",
                    f"Type: {getattr(latest,'attack_type','?')}",
                    f"Count: {getattr(latest,'count',1)}", "",
                ]

                for di, dl in enumerate(details):
                    padl = f" {dl[:pw-4]:<{pw-4}} "
                    out.append(self.term.move(py + 1 + di, px) +
                               self.term.on_black +
                               pc("│") + self.term.white(padl) + pc("│") + RESET)

                bot = py + len(details) + 1
                out.append(self.term.move(bot, px) +
                           self.term.on_black + pc("└" + "─" * (pw - 2) + "┘") + RESET)
                out.append(self.term.move(bot + 1, px) +
                           self.term.on_black +
                           self.term.bright_yellow(" Press [A] to close ".center(pw)) + RESET)

        out.append(self.term.move(self.term.height - 1, self.term.width - 1))
        out.append("\033[?25l")
        sys.stdout.write("".join(out))
        sys.stdout.flush()


    # ── Background threads ────────────────────────────────────────────────────

    def update_system_info(self):
        while self.running:
            try:
                self.sys_info_cache, self.sys_info_os = get_system_info()
            except Exception:
                pass
            time.sleep(self.sys_info_interval)

    def handle_input(self):
        with self.term.cbreak():
            while self.running:
                key = self.term.inkey(timeout=0.05)
                if not key:
                    continue

                k = key.lower()

                # ── ARP input intercept ───────────────────────────────────────
                if self.arp_input_mode:
                    if key.code == self.term.KEY_ENTER:
                        raw    = self.arp_input_buffer.strip()
                        ifaces = list(self.arp_poison_panel.ifaces)
                        if raw.isdigit() and 1 <= int(raw) <= len(ifaces):
                            self.arp_poison_panel.selected_iface = ifaces[int(raw) - 1]
                        else:
                            self.arp_poison_panel.selected_iface = raw
                        self.arp_input_mode               = False
                        self.arp_input_buffer             = ""
                        self.arp_poison_panel.input_ready = True
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.arp_input_buffer = self.arp_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.arp_input_buffer += str(key)
                    continue
                if self.ip_country_mode:
                    if key.code == self.term.KEY_ESCAPE:
                        self.ip_country_mode = False
                        self.ip_scan_state   = 1   
                    elif key.code == self.term.KEY_LEFT and self.ip_country_options:
                        self.ip_country_index = (
                            self.ip_country_index - 1
                        ) % len(self.ip_country_options)
                    elif key.code == self.term.KEY_RIGHT and self.ip_country_options:
                        self.ip_country_index = (
                            self.ip_country_index + 1
                        ) % len(self.ip_country_options)
                    elif key.code == self.term.KEY_ENTER and self.ip_country_options:
                        self.ip_selected_country = self.ip_country_options[self.ip_country_index]
                        self.ip_country_mode = False
                        self.ip_input_mode = "ip_threads"
                        self.ip_input_buffer = ""
                    continue

                # ── IP scan thread-count input intercept ──────────────────────
                if self.ip_input_mode == "ip_threads":
                    if key.code == self.term.KEY_ENTER:
                        raw     = self.ip_input_buffer.strip()
                        threads = int(raw) if raw.isdigit() and int(raw) > 0 else 250
                        self.ip_input_mode   = False
                        self.ip_input_buffer = ""
                        blocks = self.ip_scan_panel.blocks_for_country(self.ip_selected_country)
                        self.ip_scan_panel.start(threads=threads, blocks=blocks)

                    elif key.code == self.term.KEY_ESCAPE:
                        self.ip_input_mode   = False
                        self.ip_input_buffer = ""
                        self.ip_scan_state   = 1   # back to open-but-idle
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.ip_input_buffer = self.ip_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.ip_input_buffer += str(key)
                    continue

                if self.netscan_input_mode:
                    if key.code == self.term.KEY_ENTER:
                        raw    = self.netscan_input_buffer.strip()
                        ifaces = list(self.netscan.ifaces)
                        if raw.isdigit() and 1 <= int(raw) <= len(ifaces):
                            choice = ifaces[int(raw) - 1]
                        else:
                            choice = raw
                        self.netscan.set_interface(choice)
                        self.netscan_input_mode   = False
                        self.netscan_input_buffer = ""
                        if self.netscan.scan_done:
                            with self.netscan._lock:
                                self.netscan.results.clear()
                            self.netscan.scan_done = False
                        self.netscan.start_scan()
                    elif key.code == self.term.KEY_ESCAPE:
                        self.netscan_input_mode   = False
                        self.netscan_input_buffer = ""
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.netscan_input_buffer = self.netscan_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.netscan_input_buffer += str(key)
                    continue

                if self.mass_input_mode:
                    if key.code == self.term.KEY_ENTER:
                        raw = self.mass_input_buffer.strip()
                        self.mass_input_mode   = False
                        self.mass_input_buffer = ""
                        self.mass_scanner.save = True
                        cblocks = self.mass_scanner.blocks_for_country(raw) if raw else []
                        if cblocks:
                            self.mass_scanner.country = raw.upper()
                            self.mass_scanner.start(blocks=cblocks)
                        else:
                            blocks = raw.replace(",", " ").split()
                            if blocks:
                                self.mass_scanner.country = ", ".join(blocks)
                                self.mass_scanner.start(blocks=blocks)
                            else:
                                self.mass_scanner.country = None
                                self.mass_scanner.start()
                    elif key.code == self.term.KEY_ESCAPE:
                        self.mass_input_mode   = False
                        self.mass_input_buffer = ""
                        self.mass_mode         = False
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.mass_input_buffer = self.mass_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.mass_input_buffer += str(key)
                    continue

                # ── Normal key handling ───────────────────────────────────────
                if k in ("q",) or key.code == self.term.KEY_ESCAPE:
                    self.running = False

                elif key == " ":
                    if self.paused:
                        self.start_time = (time.time() -
                                           (self.pause_rotation / (-2 * math.pi)) *
                                           self.rotation_period)
                    else:
                        self.pause_rotation = self.get_rotation()
                    self.paused = not self.paused

                elif k == "t": self.cycle_theme()
                elif k == "l": self.lighting            = not self.lighting
                elif k == "p": self.plus_mode           = not self.plus_mode
                elif k == "c": self.show_legend         = not self.show_legend
                elif k == "d": self.death_star_mode     = not self.death_star_mode
                elif k == "a": self.show_attack_details = not self.show_attack_details

                elif k == "o":
                    self.operator_mode = not self.operator_mode
                    if self.operator_mode:
                        self.netscan_mode = False
                        self.mass_mode    = False

                elif k == "i":
                    if self.ids_panel_state == 0:       # open panel
                        self.ids_panel_state          = 1
                        self.ids_mode                 = True
                        self.netscan_mode             = False
                        self.operator_mode            = False
                        self.mass_mode                = False
                        self.ids_panel.stop_requested = False
                        self.ids_panel.scanning       = False
                        self.ids_panel.scan_complete  = False

                    elif self.ids_panel_state == 1:     # start scan
                        self.ids_panel_state          = 2
                        self.ids_panel.stop_requested = False
                        self.ids_panel.scanning       = False
                        self.ids_panel.scan_complete  = False
                        threading.Thread(target=self.ids_panel.run_loop, daemon=True).start()

                    elif self.ids_panel_state == 2:     # stop scan
                        self.ids_panel_state          = 3
                        self.ids_panel.stop_requested = True
                        self.ids_panel.scanning       = False

                    elif self.ids_panel_state == 3:     # close panel
                        self.ids_panel_state          = 0
                        self.ids_mode                 = False
                        self.ids_panel.scan_complete  = False
                        self.ids_panel.stop_requested = False

                elif k == "x":
                    if self.arp_poison_panel_state == 0:    # open panel
                        self.arp_poison_panel_state          = 1
                        self.arp_posion_mode                 = True
                        self.arp_poison_panel.active         = False
                        self.arp_poison_panel.inactive       = False
                        self.arp_poison_panel.stop_requested = False
                        self.ids_mode = self.netscan_mode = self.operator_mode = self.mass_mode = False

                    elif self.arp_poison_panel_state == 1:  # arm — enter input mode, start thread
                        self.arp_poison_panel_state          = 2
                        self.arp_poison_panel.active         = False
                        self.arp_poison_panel.inactive       = False
                        self.arp_poison_panel.stop_requested = False
                        self.arp_poison_panel.input_ready    = False
                        self.arp_input_mode                  = True
                        self.arp_input_buffer                = ""
                        threading.Thread(target=self.arp_poison_panel.cache_poison,
                                         daemon=True).start()

                    elif self.arp_poison_panel_state == 2:  # stop payload
                        self.arp_poison_panel_state          = 3
                        self.arp_poison_panel.active         = False
                        self.arp_poison_panel.inactive       = False
                        self.arp_poison_panel.stop_requested = True
                        self.arp_input_mode                  = False

                    elif self.arp_poison_panel_state == 3:  # close panel
                        self.arp_poison_panel_state          = 0
                        self.arp_posion_mode                 = False
                        self.arp_poison_panel.stop_requested = False
                        self.arp_poison_panel.inactive       = False

                elif k == "s":
                    if not self.netscan_mode:
                        self.netscan_mode    = True
                        self.operator_mode   = False
                        self.ids_mode        = False
                        self.arp_posion_mode = False
                        self.mass_mode       = False
                        self._open_netscan_picker()
                    elif not self.netscan.scanning:
                        self._open_netscan_picker()

                elif k == "m":
                    if not self.mass_mode:
                        self.mass_mode       = True
                        self.netscan_mode    = False
                        self.operator_mode   = False
                        self.ids_mode        = False
                        self.arp_posion_mode = False
                        if not self.mass_scanner.scanning:
                            self._open_mass_picker()
                    elif self.mass_scanner.scanning:
                        self.mass_scanner.scanning = False
                    else:
                        self.mass_mode = False

                elif k == "m":
                    if self.ip_scan_state == 0:             # open panel
                        self.ip_scan_state = 1
                        self.ip_scan_mode  = True
                        self.ids_mode = self.netscan_mode = self.operator_mode = False

                    elif self.ip_scan_state == 1:           # choose country (if any), then prompt threads
                        if not self.ip_country_options:
                            self.ip_selected_country = None          # no countries available — scan all
                            self.ip_scan_state   = 2
                            self.ip_input_mode   = "ip_threads"
                            self.ip_input_buffer = ""
                        else:
                            self.ip_country_index = 0
                            self.ip_country_mode  = True
                            self.ip_scan_state    = 2
                            # ip_input_mode is set later, once a country is actually chosen (ENTER below)

                    elif self.ip_scan_state == 2:           # stop scan
                        self.ip_scan_state          = 3
                        self.ip_scan_panel.scanning = False
                        self.ip_input_mode          = False

                    elif self.ip_scan_state == 3:           # close panel
                        self.ip_scan_state           = 0
                        self.ip_scan_mode            = False
                        self.ip_scan_panel.scan_done = False
    # ── Main run loop ─────────────────────────────────────────────────────────

    def run(self):
        if self.use_real_logs:
            self.log_parser.start()

        try:
            self.sys_info_cache, self.sys_info_os = get_system_info()
        except Exception:
            pass

        threading.Thread(target=self.handle_input,       daemon=True).start()
        threading.Thread(target=self.update_system_info, daemon=True).start()

        print("\033[?25l", end="", flush=True)
        print("\033[2J\033[H", end="", flush=True)

        with self.term.fullscreen(), self.term.hidden_cursor():
            try:
                while self.running:
                    t0    = time.time()
                    self.render()
                    sleep = max(0, 0.050 - (time.time() - t0))
                    if sleep:
                        time.sleep(sleep)
            except KeyboardInterrupt:
                pass
            finally:
                self.running = False
                print("\033[?25h", end="", flush=True)