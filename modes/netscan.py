from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import socket
import threading
from datetime import datetime

from variables.ether.icmp     import ping
from variables.ether.ports    import ports
from variables.nodeinfo.hostname import get_hostname
from variables.nodeinfo.os    import os_detect
from variables.utils.dataset  import JsonlWriter

try:
    import netifaces
    HAS_NETIFACES = True
except Exception:
    HAS_NETIFACES = False

BASE_DIR = Path(__file__).resolve().parent


class NetScan:
    def __init__(self):
        self.results:   list[dict] = []
        self.scanning   = False
        self.scan_done  = False
        self.scan_range = ""
        self._lock      = threading.Lock()
        self.log_path   = BASE_DIR / "logs" / "netscan.log"
        self.writer     = JsonlWriter("netscan")

        self.ifaces:      list[str] = []
        self._iface_meta: dict      = {}
        self.selected_iface         = None
        self._scan_base             = None

    def _scan_host(self, ip: str):
        if not ping(ip):
            return

        entry = {
            "ip":       ip,
            "hostname": get_hostname(ip),
            "ports":    ports.port_check(ip),
            "os":       os_detect(ip),
            "ts":       datetime.now().strftime("%H:%M:%S"),
        }
        with self._lock:
            self.results.append(entry)
        self.writer.write({
            "ip":       entry["ip"],
            "hostname": entry["hostname"],
            "ports":    entry["ports"],
            "os":       entry["os"],
        })

    def refresh_interfaces(self):
        names, meta = [], {}
        if HAS_NETIFACES:
            try:
                for name in netifaces.interfaces():
                    try:
                        addrs = netifaces.ifaddresses(name).get(netifaces.AF_INET, [])
                    except Exception:
                        continue
                    for a in addrs:
                        ip = a.get("addr", "")
                        if not ip or ip.startswith("127."):
                            continue
                        base  = ip.rsplit(".", 1)[0] + "."
                        label = f"{name}  {ip}"
                        names.append(label)
                        meta[label] = {"iface": name, "ip": ip, "base": base}
                        break
            except Exception:
                pass
        self.ifaces      = names
        self._iface_meta = meta
        return names

    def set_interface(self, choice: str):
        choice              = (choice or "").strip()
        self.selected_iface = choice or None
        meta                = self._iface_meta.get(choice)
        if meta:
            self._scan_base = meta["base"]
        elif choice:
            raw   = choice.split("/")[0].strip()
            parts = [p for p in raw.split(".") if p != ""]
            self._scan_base = ".".join(parts[:3]) + "." if len(parts) >= 3 else None
        else:
            self._scan_base = None

    def _resolve_base(self, subnet: str) -> str:
        if self._scan_base:
            return self._scan_base
        if subnet:
            base = subnet
        else:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                base = s.getsockname()[0]
                s.close()
            except Exception:
                base = "192.168.1.0"
        return base.rsplit(".", 1)[0] + "."

    def start_scan(self, subnet: str = ""):
        if self.scanning:
            return

        self.results.clear()
        self.scan_done = False
        self.scanning  = True

        def _worker():
            self.writer.start_run("scan")
            base            = self._resolve_base(subnet)
            self.scan_range = base + "0/24"

            threads = [
                threading.Thread(target=self._scan_host, args=(f"{base}{i}",), daemon=True)
                for i in range(1, 255)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)

            self.scanning  = False
            self.scan_done = True

        threading.Thread(target=_worker, daemon=True).start()


net_scan_panel = NetScan()
scan_mode      = net_scan_panel.start_scan