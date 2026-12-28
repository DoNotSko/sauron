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
from frontend.canvas                import Canvas, Menu, Pane, fit, pad, has_truecolor
from variables.nodeinfo.firewall    import FirewallLogParser
from variables.nodeinfo.system_info import get_system_info
from modes.netscan                  import net_scan_panel
from modes.IDS                      import ids_panel
from modes.ip_scan                  import mass_ip_scanner
from modes.probe                    import prober
from variables.poisons.ARP          import arp_p, arp_poison
from variables.utils.countries      import list_countries
from frontend.constants             import VERSION, CREDIT, RESET, WHITE, lerp, build_palette

FPS = 24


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
        "bright_red":     (255, 60,  52),  "red":            (255, 0,   0),
        "orange":         (255, 165, 0),   "purple":         (138, 43,  226),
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
        self._accent             = self._RGB.get(self.theme["globe"], (0, 255, 65))
        self.pal                 = build_palette(self._accent)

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

        self.running                = True
        self.globe                  = None

        self.ids_panel_state        = 0
        self.arp_poison_panel_state = 0

        # ARP input state
        self.arp_input_mode         = False
        self.arp_input_buffer       = ""

        self.netscan_input_mode   = False
        self.netscan_input_buffer = ""

        self.mass_input_mode      = False
        self.mass_input_buffer    = ""
        self.mass_pick_index      = 0
        self._mass_opts_cache     = None

        self.probe_mode           = False
        self.probe_input_mode     = False
        self.probe_input_buffer   = ""

        self.menu_mode            = False
        self.menu_index           = 0
        self.menu_items           = [
            ("Attack Globe", "Live 3D attack map",          None),
            ("Net Scan",     "Scan the local subnet",       "S"),
            ("IDS",          "Intrusion detection",         "I"),
            ("ARP Poison",   "ARP / VLAN MITM",             "X"),
            ("Mass IP Scan", "Internet-wide port sweep",    "M"),
            ("Probe",        "Port-probe an IP / host / file", "R"),
            ("Operator",     "Detailed attack stats",       "O"),
        ]
        self.modules_menu = Menu([(l, b, (h or ""), None) for l, b, h in self.menu_items])

        # Header tab bar (animated sliding bracket)
        self.tab_defs = [("Globe", 0), ("Net", 1), ("IDS", 2), ("ARP", 3),
                         ("Mass", 4), ("Probe", 5), ("Ops", 6), ("Menu", 7)]
        self.tabs     = Menu([(lbl, "", "", idx) for lbl, idx in self.tab_defs])
        self.mark     = None

        # Render state
        self.truecolor = True
        self._prev     = None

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
        self.prober                           = prober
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
        self.theme   = self.THEMES[self.theme_names[self.current_theme_index]]
        self._accent = self._RGB.get(self.theme["globe"], (0, 255, 65))
        self.pal     = build_palette(self._accent)

    def get_rotation(self):
        if self.paused:
            return self.pause_rotation
        return -(time.time() - self.start_time) / self.rotation_period * 2 * math.pi

    # Ripple cadence (seconds): first wave, then one every PERIOD, each lasting RISE.
    _PULSE_FIRST, _PULSE_PERIOD, _PULSE_RISE = 1.2, 5.0, 1.25

    def _globe_pulse(self, rotation):
        # Seconds since start, recovered from the rotation clock so it freezes on pause.
        if self.rotation_period <= 0:
            return None
        elapsed = -rotation * self.rotation_period / (2 * math.pi)
        w = ((elapsed - self._PULSE_FIRST) % self._PULSE_PERIOD) / self._PULSE_RISE
        return w if 0.0 <= w < 1.0 else None

    def _globe_rgb(self, ch, cidx, shaded):
        if ch == "*":
            return lerp(self._accent, WHITE, .55)
        if cidx > 0:
            palette = self._SKITTLES if self.theme.get("skittles") else self._RAINBOW
            r, g, b = palette[(cidx - 1) % len(palette)]
        else:
            r, g, b = self._accent
        if shaded:
            r, g, b = int(r * .6), int(g * .6), int(b * .6)
        return (r, g, b)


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


    # ── Navigation / mode helpers ─────────────────────────────────────────────

    def _open_netscan_picker(self):
        self.netscan.refresh_interfaces()
        self.netscan_input_mode   = True
        self.netscan_input_buffer = ""

    def _open_mass_picker(self):
        self.mass_input_mode   = True
        self.mass_input_buffer = ""

    def _back_to_globe(self):
        if self.ids_panel_state:
            self.ids_panel.stop_requested = True
            self.ids_panel.scanning       = False
            self.ids_panel_state          = 0
        if self.arp_poison_panel_state:
            self.arp_poison_panel.stop_requested = True
            self.arp_poison_panel.active         = False
            self.arp_poison_panel_state          = 0
        if self.mass_scanner.scanning:
            self.mass_scanner.scanning = False
        self.prober.stop()
        self.menu_mode          = False
        self.netscan_mode       = False
        self.netscan_input_mode = False
        self.operator_mode      = False
        self.death_star_mode    = False
        self.mass_mode          = False
        self.mass_input_mode    = False
        self.probe_mode         = False
        self.probe_input_mode   = False
        self.ids_mode           = False
        self.arp_posion_mode    = False
        self.arp_input_mode     = False

    def _menu_activate(self):
        label = self.menu_items[self.menu_index][0]
        if label == "Attack Globe":
            self._back_to_globe()
            return
        self.menu_mode       = False
        self.netscan_mode    = False
        self.operator_mode   = False
        self.ids_mode        = False
        self.arp_posion_mode = False
        self.mass_mode       = False
        self.probe_mode      = False

        if label == "Net Scan":
            self.netscan_mode = True
            if not self.netscan.scanning:
                self._open_netscan_picker()
        elif label == "IDS":
            self.ids_mode = True
            if self.ids_panel_state == 0:
                self.ids_panel_state          = 1
                self.ids_panel.stop_requested = False
                self.ids_panel.scanning       = False
                self.ids_panel.scan_complete  = False
        elif label == "ARP Poison":
            self.arp_posion_mode = True
            if self.arp_poison_panel_state == 0:
                self.arp_poison_panel_state          = 1
                self.arp_poison_panel.active         = False
                self.arp_poison_panel.inactive       = False
                self.arp_poison_panel.stop_requested = False
        elif label == "Mass IP Scan":
            self.mass_mode = True
            if not self.mass_scanner.scanning:
                self._open_mass_picker()
        elif label == "Probe":
            self.probe_mode = True
            if not self.prober.scanning:
                self.probe_input_mode   = True
                self.probe_input_buffer = ""
        elif label == "Operator":
            self.operator_mode = True

    def _active_tab(self):
        if self.netscan_mode:    return 1
        if self.ids_mode:        return 2
        if self.arp_posion_mode: return 3
        if self.mass_mode:       return 4
        if self.probe_mode:      return 5
        if self.operator_mode:   return 6
        return 0

    def _switch_tab(self, delta):
        idx = (self._active_tab() + delta) % len(self.menu_items)
        self.menu_mode = self.netscan_mode = self.ids_mode = False
        self.arp_posion_mode = self.mass_mode = self.probe_mode = self.operator_mode = False
        self.netscan_input_mode = self.mass_input_mode = False
        self.probe_input_mode = self.arp_input_mode = False
        if   idx == 1: self.netscan_mode    = True
        elif idx == 2: self.ids_mode        = True
        elif idx == 3: self.arp_posion_mode = True
        elif idx == 4: self.mass_mode       = True
        elif idx == 5: self.probe_mode      = True
        elif idx == 6: self.operator_mode   = True

    def _header_tab_index(self):
        if self.menu_mode:       return 7
        if self.netscan_mode:    return 1
        if self.ids_mode:        return 2
        if self.arp_posion_mode: return 3
        if self.mass_mode:       return 4
        if self.probe_mode:      return 5
        if self.operator_mode:   return 6
        return 0

    @staticmethod
    def _threat_role(t):
        return ("ok"   if t in ("SAFE", "ISP")        else
                "warn" if t == "CLOUD"                 else
                "bad"  if t in ("HOSTING", "UNKNOWN")  else "paper")

    @staticmethod
    def _pct(s):
        s = str(s)
        i = s.rfind("%")
        if i <= 0:
            return None
        j = i
        while j > 0 and s[j - 1].isdigit():
            j -= 1
        try:
            return max(0.0, min(1.0, int(s[j:i]) / 100))
        except ValueError:
            return None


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


    # ── Panels (rendered through a Pane) ──────────────────────────────────────

    def _prompt(self, p, buffer):
        blink = "█" if time.time() % 1 < .6 else " "
        p.line(("› ", "accent"), (buffer + blink, "paper"))

    def _mass_all(self):
        if self._mass_opts_cache is None:
            self._mass_opts_cache = [("", "Random public IPv4")] + list_countries()
        return self._mass_opts_cache

    def _mass_options(self):
        """All targets, narrowed by whatever is typed (name or code substring)."""
        q = self.mass_input_buffer.strip().lower()
        if not q:
            return self._mass_all()
        return [o for o in self._mass_all() if q in o[1].lower() or q in o[0].lower()]

    def _draw_scroll_list(self, p, rows, index, empty=""):
        """Render a scrolling, highlighted list of (left, right) string rows."""
        vis = max(1, p.left - 1)
        if not rows:
            if empty:
                p.say(empty, "dim", dot="warn")
            return
        n   = len(rows)
        top = 0 if n <= vis else max(0, min(index - vis // 2, n - vis))
        rw  = 8
        lw  = max(4, p.w - 3 - rw - 1)
        for i in range(top, min(n, top + vis)):
            left, right = rows[i]
            sel = (i == index)
            p.line((" › " if sel else "   ", "accent"),
                   (pad(fit(left, lw), lw), "paper" if sel else "dim"),
                   (" " + fit(right, rw), "accent" if sel else "faint"))

    def _draw_iface_picker(self, p, infos, buffer):
        p.line(("Select an interface", "dim"))
        p.rule()
        if infos:
            for i, d in enumerate(infos, 1):
                dot = "ok" if (d.get("up") and d.get("ip")) else "faint"
                ipv = (d.get("ip") or "no IPv4", "paper" if d.get("ip") else "faint")
                p.line((f" {i} ", "accent"), ("● ", dot),
                       (pad(fit(d.get("name", "?"), 26), 28), "paper"), ipv)
        else:
            p.say("no interfaces found — type a subnet base, e.g. 192.168.1", "dim", dot="warn")
        p.gap()
        self._prompt(p, buffer)
        p.line(("number or name, then Enter  ·  Esc to cancel", "faint"))

    def _panel_netscan(self, p):
        ns = self.netscan
        with ns._lock:
            results = list(ns.results)

        if ns.scanning:
            st, role = "Scanning", "accent"
        elif ns.scan_done:
            st, role = "Complete", "ok"
        else:
            st, role = "Ready", "dim"

        p.state(st, role, busy=ns.scanning)
        p.field("Interface", "selecting…" if self.netscan_input_mode else (ns.selected_iface or "auto"))
        p.field("Range",     ns.scan_range or "—")
        p.field("Hosts",     (str(len(results)), "ok" if results else "dim"))
        p.gap()

        if self.netscan_input_mode:
            self._draw_iface_picker(p, getattr(ns, "iface_infos", []), self.netscan_input_buffer)
            return

        p.rule()
        if not results:
            p.say("scanning…" if ns.scanning else "no results — press S to pick an interface", "dim")
            return
        for r in results[-max(1, p.left):]:
            ports = ",".join(str(x) for x in r["ports"]) if r["ports"] else "none"
            host  = r["hostname"] or "—"
            p.line((pad(r["ip"], 16), "paper"), (pad(fit(host, 18), 20), "dim"),
                   (ports, "ok" if r["ports"] else "faint"))

    def _panel_ids(self, p):
        ids = self.ids_panel
        if ids.scanning:
            st, role = "Monitoring", "accent"
        elif ids.scan_complete:
            st, role = "Terminated", "bad"
        else:
            st, role = "Standby", "dim"

        alerts = getattr(ids, "alerts", []) or []
        p.state(st, role, busy=ids.scanning)
        p.field("Subnet",  ids.subnet or "auto-detect")
        p.field("Devices", str(len(ids.current_devices)))
        p.field("Alerts",  (str(len(alerts)), "warn" if alerts else "dim"))
        p.gap()
        p.rule()

        if not alerts:
            p.say("waiting for results…" if ids.scanning else "no alerts yet", "dim")
            return
        for a in alerts[-max(1, p.left):]:
            line  = a.split("\n")[0]
            dot   = ("bad"  if "[X]" in line else "warn" if "[!]" in line else
                     "ok"   if "[+]" in line else "paper")
            clean = line.replace("[!]", "").replace("[+]", "").replace("[X]", "").strip()
            p.say(clean, "paper", dot=dot)

    def _panel_arp(self, p):
        ap = self.arp_poison_panel
        if ap.active:
            st, role = "Poisoning", "bad"
        elif ap.inactive:
            st, role = "Disengaged", "dim"
        else:
            st, role = "Armed", "warn"

        p.state(st, role, busy=ap.active)
        p.field("Router", ap.router_ip or "auto-detect")
        p.field("Target", getattr(ap, "target_ip", None) or "none")
        p.gap()

        if self.arp_input_mode:
            self._draw_iface_picker(p, getattr(ap, "iface_infos", []), self.arp_input_buffer)
            return

        p.rule()
        resp = getattr(ap, "response", [])
        if isinstance(resp, dict):
            resp = list(resp.values())
        if not resp:
            p.say("deploying payload…" if ap.active else "no response yet", "dim")
            return
        for a in resp[-max(1, p.left):]:
            p.say(str(a).split("\n")[0], "paper", dot="ok")

    def _panel_mass(self, p):
        ms  = self.mass_scanner
        st_ = ms.status
        if self.mass_input_mode:
            st, role = "Awaiting target", "warn"
        elif ms.scanning:
            st, role = "Scanning", "accent"
        elif ms.scan_done:
            st, role = "Complete", "ok"
        else:
            st, role = "Idle", "dim"

        p.state(st, role, busy=ms.scanning)
        p.field("Target",  ms.country or "random public IPv4")
        p.field("Scanned", f"{st_['Scanned']:,}")
        p.field("Online",  (f"{st_['Online']:,}", "ok"))
        p.field("Errors",  (f"{st_['Errors']:,}", "dim"))
        p.gap()

        if self.mass_input_mode:
            opts = self._mass_options()
            n    = len(opts)
            self.mass_pick_index = min(self.mass_pick_index, max(0, n - 1))
            q    = self.mass_input_buffer
            pos  = f"{self.mass_pick_index + 1}/{n}" if n else "0/0"
            p.line(("↑↓ move  ·  type to filter  ·  Enter start  ·  Esc back", "dim"))
            p.rule()
            p.line(("filter  ", "dim"),
                   ((q + "█") if q else f"(all {len(self._mass_all())} targets)",
                    "paper" if q else "faint"),
                   ("   " + pos, "faint"))
            rows = [(name, (code.upper() if code else "random")) for code, name in opts]
            self._draw_scroll_list(p, rows, self.mass_pick_index,
                                   empty=f"no match — Enter to use “{q}” as a range")
            return

        p.rule()
        found = st_["Found"]
        if not found:
            p.say("scanning…" if ms.scanning else "no hits yet", "dim")
            return
        for ip, port in found[-max(1, p.left):]:
            p.line((pad(ip, 20), "paper"), (f":{port}", "accent"))

    def _panel_probe(self, p):
        pr = self.prober
        if self.probe_input_mode:
            st, role = "Awaiting target", "warn"
        elif pr.scanning:
            st, role = "Probing", "accent"
        elif pr.scan_done:
            st, role = "Complete", "ok"
        else:
            st, role = "Idle", "dim"

        p.state(st, role, busy=pr.scanning)
        p.field("Target", pr.source or "—")
        p.field("Hosts",  f"{pr.done_hosts}/{len(pr.targets)}")
        p.field("Open",   (f"{pr.online}", "ok"))
        p.field("Errors", (f"{pr.errors}", "dim"))
        p.gap()

        if self.probe_input_mode:
            p.line(("Target", "dim"))
            p.rule()
            p.field("single", "scanme.nmap.org   192.0.2.10   10.0.0.1")
            p.field("batch",  "hosts.txt  (one host per line)")
            p.gap()
            self._prompt(p, self.probe_input_buffer)
            return

        if pr.scanning or pr.scan_done:
            p.bar((pr.scanned / pr.total) if pr.total else 0.0)
        p.rule()
        found = pr.found
        if found:
            for host, port, service in found[-max(1, p.left):]:
                p.line((pad(fit(host, 21), 22), "paper"), (pad(str(port), 7), "accent"), (service, "dim"))
        elif pr.scan_done:
            p.say("no open ports found", "dim")
        else:
            p.say("probing…" if pr.scanning else "no results yet", "dim")
        if pr.out and p.left > 1:
            p.gap()
            p.field("Saved", (pr.out, "dim"))

    def _module_statuses(self):
        """Live one-line status for every other module, for the Operator panel."""
        ns = self.netscan
        with ns._lock:
            nres = len(ns.results)
        ids = self.ids_panel
        ia  = len(getattr(ids, "alerts", []) or [])
        ap  = self.arp_poison_panel
        ms  = self.mass_scanner
        pr  = self.prober
        hits = len(ms.status.get("Found") or [])

        rows = []
        if ns.scanning:      rows.append(("Net Scan",   "scanning",              "accent", True))
        elif ns.scan_done:   rows.append(("Net Scan",   f"{nres} hosts",         "ok",     False))
        else:                rows.append(("Net Scan",   "ready",                 "dim",    False))

        if ids.scanning:        rows.append(("IDS",     f"monitoring · {ia} alerts" if ia else "monitoring", "accent", True))
        elif ids.scan_complete: rows.append(("IDS",     "terminated",            "bad",    False))
        else:                   rows.append(("IDS",     "standby",               "dim",    False))

        if ap.active:                        rows.append(("ARP Poison", "poisoning",  "bad",  True))
        elif getattr(ap, "inactive", False): rows.append(("ARP Poison", "disengaged", "dim",  False))
        elif self.arp_poison_panel_state:    rows.append(("ARP Poison", "armed",      "warn", False))
        else:                                rows.append(("ARP Poison", "idle",       "dim",  False))

        if ms.scanning:      rows.append(("Mass IP",    f"scanning · {hits} hits", "accent", True))
        elif ms.scan_done:   rows.append(("Mass IP",    "complete",              "ok",     False))
        else:                rows.append(("Mass IP",    "idle",                  "dim",    False))

        if pr.scanning:      rows.append(("Probe",      "probing",               "accent", True))
        elif pr.scan_done:   rows.append(("Probe",      f"{pr.online} open",     "ok",     False))
        else:                rows.append(("Probe",      "idle",                  "dim",    False))
        return rows

    def _panel_operator(self, p):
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
        trole     = {"SAFE": "ok", "ISP": "ok", "CLOUD": "warn", "HOSTING": "bad",
                     "UNKNOWN": "bad", "LOCAL": "dim"}

        p.line(("total ", "dim"), (str(len(conns)), "paper"), ("    tcp ", "dim"), (str(tcp), "paper"),
               ("    udp ", "dim"), (str(udp), "paper"), ("    scans ", "dim"),
               (str(scan_cnt), "warn" if scan_cnt else "dim"))
        p.gap()
        p.line(("Modules", "dim"))
        p.rule()
        for name, text, role, busy in self._module_statuses():
            p.line(("● ", "accent" if busy else role), (f"{name:<12}", "paper"), (text, role))
        p.gap()
        p.line(("Threat breakdown", "dim"))
        p.rule()
        for k, v in threat_map.items():
            p.field(k.lower(), (str(v), trole.get(k, "paper")))
        p.gap()
        p.line(("Top sources", "dim"))
        p.rule()
        if top_ips:
            for ip, cnt in top_ips:
                p.line((pad(ip, 18), "paper"), (str(cnt), "dim"))
        else:
            p.say("none", "faint")
        if p.left > 3:
            p.gap()
            p.line(("Top ports", "dim"))
            p.rule()
            for port, cnt in top_ports:
                svc = next((getattr(c, "service", "?") for c in conns if getattr(c, "port", "") == port), "?")
                p.line((pad(f":{port}", 8), "paper"), (pad(fit(svc, 11), 12), "dim"), (str(cnt), "paper"))


    # ── Main / side / chrome drawing ──────────────────────────────────────────

    def _paste_grid(self, c, ox, oy, iw, ih, grid):
        for gy in range(min(len(grid), ih)):
            Y = oy + gy
            if not (0 <= Y < c.h):
                continue
            row, crow = grid[gy], c.rows[Y]
            for gx in range(min(len(row), iw)):
                ch, cidx, shaded = row[gx]
                if ch == " ":
                    continue
                X = ox + gx
                if 0 <= X < c.w:
                    crow[X] = (ch, self._globe_rgb(ch, cidx, shaded), None)

    def _view_title(self):
        if self.menu_mode:       return "Modules"
        if self.operator_mode:   return "Operator"
        if self.netscan_mode:    return "Net Scan"
        if self.ids_mode:        return "Intrusion Detection"
        if self.arp_posion_mode: return "ARP Cache Poison"
        if self.mass_mode:       return "Mass IP Scanner"
        if self.probe_mode:      return "Probe"
        if self.death_star_mode: return "Death Star"
        return "Attack Globe"

    def _draw_main(self, c, x, y, w, h):
        pal = self.pal
        # No frame title: the active header tab is the label (the bracket drops
        # into the frame), so a title here would collide with it.
        c.box(x, y, w, h, pal)

        if self.menu_mode:
            cx, cy = x + 3, y + 2
            c.text(cx, cy, "MODULES", pal["accent"])
            c.text(cx, cy + 1, "─" * (w - 8), pal["faint"])
            self.modules_menu.index = self.menu_index
            self.modules_menu.draw(c, cx, cy + 3, w - 7, pal, pitch=2)
            c.text(x + w - len(CREDIT) - 4, y + h - 1, f" {CREDIT} ", pal["dim"])
            return

        panel = (self.operator_mode or self.netscan_mode or self.ids_mode
                 or self.arp_posion_mode or self.mass_mode or self.probe_mode)

        if not panel:
            iw, ih = w - 2, h - 2
            ox, oy = x + 1, y + 1
            rotation = self.get_rotation()
            rainbow  = self.theme.get("rainbow",  False)
            skittles = self.theme.get("skittles", False)
            if self.death_star_mode:
                grid = self.render_death_star(iw, ih, rotation, rainbow, skittles)
            else:
                if self.globe is None or self.globe.width != iw or self.globe.height != ih:
                    self.globe = Globe(iw, ih)
                    for lat, lon, lbl in self.test_locations:
                        self.globe.add_attack(lat, lon, lbl)
                self.globe.lighting  = self.lighting
                self.globe.plus_mode = self.plus_mode
                grid = self.globe.render(rotation, rainbow, skittles, self._globe_pulse(rotation))
            self._paste_grid(c, ox, oy, iw, ih, grid)
            return

        p = Pane(c, x + 3, y + 2, w - 6, h - 3, pal, time.time())
        if self.operator_mode:   self._panel_operator(p)
        elif self.netscan_mode:  self._panel_netscan(p)
        elif self.ids_mode:      self._panel_ids(p)
        elif self.arp_posion_mode: self._panel_arp(p)
        elif self.mass_mode:     self._panel_mass(p)
        elif self.probe_mode:    self._panel_probe(p)

    def _draw_feed(self, c, x, y, w, h):
        pal = self.pal
        c.box(x, y, w, h, pal, "Live Feed")
        p  = Pane(c, x + 2, y + 1, w - 4, h - 2, pal, time.time())
        cw = p.w

        show_src  = cw >= 24
        show_port = cw >= 31
        show_cc   = cw >= 34
        show_th   = cw >= 42

        hdr = "  " + f"{'time':<8}"
        if show_src:  hdr += " " + f"{'source':<15}"
        if show_port: hdr += " " + f"{'port':<6}"
        if show_cc:   hdr += " " + f"{'cc':<2}"
        if show_th:   hdr += " " + f"{'threat':<7}"
        p.line((fit(hdr, cw), "dim"))

        conns = self.log_parser.get_connections()
        if not conns:
            reason = {
                "permission": "Log found but not readable - run as admin (see README)",
                "not_found":  "No firewall log - enable logging (see README)",
                "empty":      "Firewall log empty - waiting for drops",
                "stale":      "Firewall log inactive - re-enable logging",
            }.get(self.log_error,
                  "Monitoring - waiting for blocked traffic" if self.use_real_logs
                  else "No live log - see README to enable")
            p.gap()
            p.say(reason, "dim")
            if p.left > 1:
                p.gap()
                p.line((f"Last check {time.strftime('%H:%M:%S')}", "faint"))
            return

        for conn in conns[-max(1, p.left):]:
            t      = getattr(conn, "threat", "UNKNOWN")
            role   = self._threat_role(t)
            ts     = getattr(conn, "timestamp", "")
            parts  = ts.split()
            time_s = parts[-1][:8] if parts else "--------"
            ip_s   = getattr(conn, "ip", "?")[:15]
            port_s = f":{getattr(conn, 'port', '?')}"[:6]
            cc_s   = getattr(conn, "country", "??")[:2]

            segs = [("● ", role), (f"{time_s:<8}", "dim")]
            if show_src:  segs.append((f" {ip_s:<15}", "paper"))
            if show_port: segs.append((f" {port_s:<6}", "paper"))
            if show_cc:   segs.append((f" {cc_s:<2}", "dim"))
            if show_th:   segs.append((f" {t:<7}", role))
            p.line(*segs)

    def _meter(self, p, label, percent):
        w    = max(4, p.w - p.LABEL - 7)
        full = round(w * percent / 100)
        role = "bad" if percent >= 90 else "warn" if percent >= 75 else "accent"
        p.line((f"{label:<{p.LABEL}}", "dim"), ("━" * full, role), ("━" * (w - full), "ghost"),
               (f"{percent:4.0f}%", "paper"))

    def _draw_system(self, c, x, y, w, h):
        pal = self.pal
        c.box(x, y, w, h, pal, "System")
        p = Pane(c, x + 3, y + 1, w - 5, h - 2, pal, time.time())
        p.LABEL = 13

        info = dict(self.sys_info_cache or {})
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
            mac      = ":".join(f"{(uuid.getnode() >> (8*i)) & 0xff:02x}" for i in range(5, -1, -1))
        except Exception:
            local_ip = mac = "Unknown"

        user = os.environ.get("USERNAME", os.environ.get("USER", "user"))
        p.line((fit(f"{user}@{info.get('Host', '?')}", p.w), "accent"))
        p.rule()
        p.field("ip",  local_ip)
        p.field("mac", mac)

        for key in ("CPU Load", "RAM", "Disk"):
            frac = self._pct(info.get(key, ""))
            if frac is not None and p.left > 0:
                self._meter(p, key.lower(), frac * 100)

        for key in ["OS", "Kernel", "Architecture", "Host", "Network", "Terminal",
                    "Resolution", "CPU", "GPU", "Uptime", "Battery"]:
            v = info.get(key)
            if v and p.left > 0:
                p.field(key.lower(), fit(str(v), max(0, p.w - p.LABEL)))

    def _draw_header(self, c, w, main, dt):
        pal, spots = self.pal, []
        x          = 2
        if w >= 82:
            x = c.text(2, 0, "SAURON", pal["accent"]) + 3

        for (label, _, _, _), glow in zip(self.tabs.items, self.tabs.glow):
            spots.append((x - 1, x + len(label) + 2))
            x = c.text(x, 0, f" {label} ", lerp(pal["dim"], pal["paper"], glow))
            x += 1

        clock = time.strftime("%H:%M:%S")
        stat  = "running" if not self.paused else "paused"
        right = f"● {stat}   {clock}"
        if x + len(right) + 2 < w:
            rc = pal["accent"] if not self.paused else pal["warn"]
            xr = c.text(w - len(right) - 2, 0, "● ", rc)
            c.text(xr, 0, f"{stat}   {clock}", pal["dim"])

        goal      = spots[self.tabs.index]
        ease      = min(1, dt * 16)
        near      = self.mark and all(abs(a - b) < .6 for a, b in zip(self.mark, goal))
        self.mark = goal if near or not self.mark else tuple(a + (b - a) * ease for a, b in zip(self.mark, goal))
        left      = round(self.mark[0])
        rightb    = round(self.mark[1])
        c.text(left,   0, "┌", pal["accent"])
        c.text(rightb, 0, "┐", pal["accent"])
        c.text(left,   1, "┘" + " " * (rightb - left - 1) + "└", pal["accent"])

    def _hints(self):
        if self.mass_input_mode:
            return [("↑↓", "Move"), ("PgUp/Dn", "Jump"), ("Type", "Filter"), ("Enter", "Start"), ("Esc", "Back")]
        if self.netscan_input_mode or self.probe_input_mode or self.arp_input_mode:
            return [("Enter", "Submit"), ("Esc", "Cancel")]
        if self.menu_mode:
            return [("↑↓", "Move"), ("Enter", "Open"), ("←→", "Tabs"), ("Esc", "Back"), ("Q", "Quit")]
        if self.netscan_mode:
            return [("S", "Rescan"), ("←→", "Tabs"), ("Esc", "Back"), ("T", "Theme"), ("C", "Keys"), ("Q", "Quit")]
        if self.ids_mode:
            return [("I", "Start/Stop"), ("←→", "Tabs"), ("Esc", "Back"), ("T", "Theme"), ("Q", "Quit")]
        if self.arp_posion_mode:
            return [("X", "Start/Stop"), ("←→", "Tabs"), ("Esc", "Back"), ("Q", "Quit")]
        if self.mass_mode:
            return [("M", "Start/Stop"), ("←→", "Tabs"), ("Esc", "Back"), ("Q", "Quit")]
        if self.probe_mode:
            return [("R", "Start/Stop"), ("←→", "Tabs"), ("Esc", "Back"), ("Q", "Quit")]
        if self.operator_mode:
            return [("←→", "Tabs"), ("Esc", "Back"), ("T", "Theme"), ("Q", "Quit")]
        return [("Tab", "Menu"), ("S", "Net"), ("I", "IDS"), ("X", "ARP"), ("M", "Mass"),
                ("R", "Probe"), ("O", "Ops"), ("D", "Death"), ("A", "Details"),
                ("T", "Theme"), ("C", "Keys"), ("Space", "Pause"), ("Q", "Quit")]

    def _draw_footer(self, c, w, y):
        pal   = self.pal
        right = f"{self.theme['name'].lower()}  v{VERSION}"
        edge  = w - len(right) - 3
        x     = 2
        if self.paused:
            x = c.text(x, y, "Paused", pal["warn"]) + 3
        for key, label in self._hints():
            if x + len(key) + len(label) + 2 > edge:
                break
            x = c.text(x, y, f"{key})", pal["paper"])
            x = c.text(x + 1, y, label, pal["dim"]) + 2
        c.text(w - len(right) - 2, y, right, pal["dim"])

    def _draw_attack(self, c, main, H):
        conns = self.log_parser.get_connections()
        if not conns:
            return
        l   = conns[-1]
        pal = self.pal
        lines = [
            f"IP        {getattr(l, 'ip', '?')}",
            f"Location  {getattr(l, 'city', '?')}, {getattr(l, 'country_full', '?')} ({getattr(l, 'country', '??')})",
            f"ISP       {getattr(l, 'isp', '?')}",
            "",
            f"Port      {getattr(l, 'port', '?')} ({getattr(l, 'service', '?')})",
            f"Protocol  {getattr(l, 'protocol', '?')}",
            f"Time      {getattr(l, 'timestamp', '?')}",
            "",
            f"Threat    {getattr(l, 'threat', '?')}",
            f"Type      {getattr(l, 'attack_type', '?')}",
            f"Count     {getattr(l, 'count', 1)}",
        ]
        cw = min(56, main - 6)
        ch = len(lines) + 4
        x  = max(1, (main - cw) // 2)
        y  = 2
        c.fill(x - 1, y, cw + 2, ch)
        c.box(x, y, cw, ch, pal, "Attack Details", "A close")
        for i, ln in enumerate(lines):
            c.text(x + 3, y + 2 + i, fit(ln, cw - 6), pal["paper"] if ln else pal["dim"])

    def _draw_keys(self, c, main, H):
        pal  = self.pal
        keys = [
            ("S I X",  "Open Net / IDS / ARP"),
            ("M R O",  "Mass / Probe / Operator"),
            ("↑↓ ←→",  "Navigate  ·  switch tab"),
            ("Enter",  "Open, start"),
            ("Esc",    "Back to globe"),
            ("Tab",    "Modules menu"),
            ("D",      "Death Star"),
            ("A",      "Attack details"),
            ("L  P",   "Lighting  ·  plus globe"),
            ("T",      "Next theme"),
            ("Space",  "Pause rotation"),
            ("Q",      "Quit"),
        ]
        cw = 46
        ch = len(keys) + 4
        x  = max(1, (main - cw) // 2)
        y  = max(1, (H - ch) // 2)
        c.fill(x - 1, y, cw + 2, ch)
        c.box(x, y, cw, ch, pal, "Keys", "C close")
        for i, (k, label) in enumerate(keys):
            c.text(x + 4,  y + 2 + i, k,     pal["accent"])
            c.text(x + 16, y + 2 + i, label, pal["paper"])

    # ── Frame assembly ────────────────────────────────────────────────────────

    def render(self, dt=0.0):
        term = self.term
        W, H = term.width, term.height
        pal  = self.pal
        c    = Canvas(W, H, pal["bg"])

        if W < 70 or H < 20:
            msg = f"Sauron needs 70 x 20 — this window is {W} x {H}"
            c.text(max(0, (W - len(msg)) // 2), H // 2, msg, pal["paper"])
            self._flush(c)
            return

        main_w = max(44, int(W * 0.62))
        side_w = W - main_w - 1
        body_h = H - 2                     # boxes occupy rows 1 .. H-2
        feed_h = max(6, body_h // 2)
        sys_h  = body_h - feed_h
        sx     = main_w + 1

        self._draw_main(c, 0, 1, main_w, body_h)
        self._draw_feed(c, sx, 1, side_w, feed_h)
        self._draw_system(c, sx, 1 + feed_h, side_w, sys_h)

        self._draw_header(c, W, main_w, dt)
        self._draw_footer(c, W, H - 1)

        if self.show_attack_details:
            self._draw_attack(c, main_w, H)
        if self.show_legend:
            self._draw_keys(c, main_w, H)

        self._flush(c)

    def _flush(self, c):
        out = c.diff(self._prev, self.truecolor)
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        self._prev = c


    # ── Background threads ────────────────────────────────────────────────────

    def update_system_info(self):
        while self.running:
            try:
                self.sys_info_cache, self.sys_info_os = get_system_info()
            except Exception:
                pass
            time.sleep(self.sys_info_interval)

    def tick(self, dt):
        self.tabs.index  = self._header_tab_index()
        self.tabs.tick(dt)
        self.modules_menu.index = self.menu_index
        self.modules_menu.tick(dt)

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
                    elif key.code == self.term.KEY_ESCAPE:
                        self.arp_input_buffer = ""
                        self._back_to_globe()
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.arp_input_buffer = self.arp_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.arp_input_buffer += str(key)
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
                        self.netscan_input_buffer = ""
                        self._back_to_globe()
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.netscan_input_buffer = self.netscan_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.netscan_input_buffer += str(key)
                    continue

                if self.mass_input_mode:
                    opts = self._mass_options()
                    last = max(0, len(opts) - 1)
                    if key.code == self.term.KEY_ENTER:
                        raw         = self.mass_input_buffer.strip()
                        looks_range = ("/" in raw) or (raw.count(".") >= 2)
                        if opts and not looks_range:
                            raw = opts[min(self.mass_pick_index, last)][0]   # code, or "" = random
                        self.mass_input_mode   = False
                        self.mass_input_buffer = ""
                        self.mass_pick_index   = 0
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
                        self.mass_input_buffer = ""
                        self.mass_pick_index   = 0
                        self._back_to_globe()
                    elif key.code == self.term.KEY_UP:
                        self.mass_pick_index = max(0, self.mass_pick_index - 1)
                    elif key.code == self.term.KEY_DOWN:
                        self.mass_pick_index = min(last, self.mass_pick_index + 1)
                    elif key.code == self.term.KEY_PGUP:
                        self.mass_pick_index = max(0, self.mass_pick_index - 10)
                    elif key.code == self.term.KEY_PGDOWN:
                        self.mass_pick_index = min(last, self.mass_pick_index + 10)
                    elif key.code == self.term.KEY_HOME:
                        self.mass_pick_index = 0
                    elif key.code == self.term.KEY_END:
                        self.mass_pick_index = last
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.mass_input_buffer = self.mass_input_buffer[:-1]
                        self.mass_pick_index   = 0
                    elif not key.is_sequence:
                        self.mass_input_buffer += str(key)
                        self.mass_pick_index   = 0
                    continue

                if self.probe_input_mode:
                    if key.code == self.term.KEY_ENTER:
                        raw = self.probe_input_buffer.strip()
                        self.probe_input_mode   = False
                        self.probe_input_buffer = ""
                        targets, path = self.prober.parse_targets(raw)
                        if targets:
                            label = path.name if path else ", ".join(targets[:3]) + ("…" if len(targets) > 3 else "")
                            self.prober.start(targets, csv_path=path, source=label)
                        else:
                            self.probe_mode = False
                    elif key.code == self.term.KEY_ESCAPE:
                        self.probe_input_buffer = ""
                        self._back_to_globe()
                    elif key.code == self.term.KEY_BACKSPACE:
                        self.probe_input_buffer = self.probe_input_buffer[:-1]
                    elif not key.is_sequence:
                        self.probe_input_buffer += str(key)
                    continue

                if self.menu_mode:
                    if key.code == self.term.KEY_UP:
                        self.menu_index = (self.menu_index - 1) % len(self.menu_items)
                    elif key.code == self.term.KEY_DOWN:
                        self.menu_index = (self.menu_index + 1) % len(self.menu_items)
                    elif key.code == self.term.KEY_LEFT:
                        self._switch_tab(-1)
                    elif key.code == self.term.KEY_RIGHT:
                        self._switch_tab(1)
                    elif key.code == self.term.KEY_ENTER:
                        self._menu_activate()
                    elif key.code == self.term.KEY_TAB:
                        self.menu_mode = False
                    elif key.code == self.term.KEY_ESCAPE:
                        self._back_to_globe()
                    elif k == "q":
                        self.running = False
                    else:
                        for idx, item in enumerate(self.menu_items):
                            if item[2] and item[2].lower() == k:
                                self.menu_index = idx
                                self._menu_activate()
                                break
                    continue

                # ── Normal key handling ───────────────────────────────────────
                if k == "q":
                    self.running = False
                elif key.code == self.term.KEY_ESCAPE:
                    if (self.netscan_mode or self.operator_mode or self.ids_mode
                            or self.arp_posion_mode or self.mass_mode or self.probe_mode
                            or self.death_star_mode):
                        self._back_to_globe()
                    else:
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

                elif key.code == self.term.KEY_TAB:
                    self.menu_mode = True

                elif key.code == self.term.KEY_LEFT:
                    self._switch_tab(-1)
                elif key.code == self.term.KEY_RIGHT:
                    self._switch_tab(1)

                elif k == "o":
                    self.operator_mode = not self.operator_mode
                    if self.operator_mode:
                        self.netscan_mode = False
                        self.mass_mode    = False
                        self.probe_mode   = False

                elif k == "i":
                    if self.ids_panel_state == 0:       # open panel
                        self.ids_panel_state          = 1
                        self.ids_mode                 = True
                        self.netscan_mode             = False
                        self.operator_mode            = False
                        self.mass_mode                = False
                        self.probe_mode               = False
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
                        self.ids_mode = self.netscan_mode = self.operator_mode = self.mass_mode = self.probe_mode = False

                    elif self.arp_poison_panel_state == 1:  # arm — enter input mode, start thread
                        self.arp_poison_panel_state          = 2
                        self.arp_poison_panel.active         = False
                        self.arp_poison_panel.inactive       = False
                        self.arp_poison_panel.stop_requested = False
                        self.arp_poison_panel.input_ready    = False
                        self.arp_poison_panel.refresh_interfaces()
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
                        self.probe_mode      = False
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
                        self.probe_mode      = False
                        if not self.mass_scanner.scanning:
                            self._open_mass_picker()
                    elif self.mass_scanner.scanning:
                        self.mass_scanner.scanning = False
                    else:
                        self._open_mass_picker()

                elif k == "r":
                    if not self.probe_mode:
                        self.probe_mode      = True
                        self.netscan_mode    = False
                        self.operator_mode   = False
                        self.ids_mode        = False
                        self.arp_posion_mode = False
                        self.mass_mode       = False
                        if not self.prober.scanning:
                            self.probe_input_mode   = True
                            self.probe_input_buffer = ""
                    elif self.prober.scanning:
                        self.prober.stop()
                    else:
                        self.probe_mode       = False
                        self.probe_input_mode = False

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

        self.truecolor = has_truecolor(self.term)
        self._prev     = None

        print("\033[?25l", end="", flush=True)
        print("\033[2J\033[H", end="", flush=True)

        with self.term.fullscreen(), self.term.hidden_cursor():
            last = time.time()
            try:
                while self.running:
                    now = time.time()
                    dt  = min(0.25, now - last)
                    last = now
                    self.tick(dt)
                    self.render(dt)
                    sleep = max(0, 1 / FPS - (time.time() - now))
                    if sleep:
                        time.sleep(sleep)
            except KeyboardInterrupt:
                pass
            finally:
                self.running = False
                sys.stdout.write(RESET + "\033[?25h")
                sys.stdout.flush()
