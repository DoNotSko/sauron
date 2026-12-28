import csv
import socket
import sys

from threading          import Thread, Lock
from concurrent.futures import ThreadPoolExecutor
from datetime           import datetime
from pathlib            import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from variables.utils.dataset import JsonlWriter
from variables.ether.ports   import Ports

PORTS    = Ports.DEFAULT_PORTS
SERVICES = Ports.PORT_PROTOCOLS


class PortProber:

    def __init__(self):
        self.scanning     = False
        self.scan_done    = False
        self.stop_flag    = False

        self.targets      = []
        self.results      = []
        self.found        = []
        self.current      = ""
        self.source       = ""

        self.total        = 0
        self.scanned      = 0
        self.done_hosts   = 0
        self.online       = 0
        self.errors       = 0

        self.timeout      = 0.5
        self.workers      = 100
        self.out          = None
        self.save         = JsonlWriter("probe")
        self.lock         = Lock()

    @staticmethod
    def parse_targets(raw):
        raw = (raw or "").strip()
        if not raw:
            return [], None
        path = Path(raw)
        if path.is_file():
            hosts = []
            try:
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        hosts.append(line.split()[0])
            except Exception:
                return [], None
            return hosts, path
        hosts = [h for h in raw.replace(",", " ").split() if h]
        return hosts, None

    def _resolve(self, host):
        try:
            return socket.gethostbyname(host)
        except Exception:
            return None

    def _scan_port(self, ip, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                if s.connect_ex((ip, port)) == 0:
                    return port
        except OSError:
            pass
        return None

    def _probe_host(self, host):
        if self.stop_flag:
            return
        self.current = host
        ip = self._resolve(host)
        if ip is None:
            with self.lock:
                self.errors     += 1
                self.scanned    += len(PORTS)
                self.done_hosts += 1
                self.results.append({"host": host, "ip": None, "open": [], "error": "unresolved"})
            return

        open_ports = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = [pool.submit(self._scan_port, ip, p) for p in PORTS]
            for fut in futures:
                if self.stop_flag:
                    break
                port = fut.result()
                with self.lock:
                    self.scanned += 1
                    if port is not None:
                        service = SERVICES.get(port, "")
                        open_ports.append((port, service))
                        self.online += 1
                        self.found.append((host, port, service))
                        self.save.write({"host": host, "ip": ip, "port": port,
                                         "service": service, "proto": "tcp"})

        open_ports.sort()
        with self.lock:
            self.done_hosts += 1
            self.results.append({"host": host, "ip": ip, "open": open_ports, "error": None})

    def run(self, targets, csv_path=None, source=""):
        self.scanning   = True
        self.scan_done  = False
        self.stop_flag  = False

        self.targets    = list(targets)
        self.results    = []
        self.found      = []
        self.current    = ""
        self.source     = source

        self.total      = len(self.targets) * len(PORTS)
        self.scanned    = 0
        self.done_hosts = 0
        self.online     = 0
        self.errors     = 0
        self.out        = None

        self.save.start_run("probe")

        try:
            for host in self.targets:
                if self.stop_flag:
                    break
                self._probe_host(host)
        finally:
            self.scanning  = False
            self.scan_done = True
            self.current   = ""
            if csv_path is not None:
                self._write_csv(csv_path)

    def _write_csv(self, path):
        try:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            out   = path.with_name(f"{path.stem}_probe_{stamp}.csv")
            with open(out, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Host", "IP", "Open Ports", "Count", "Status"])
                for r in self.results:
                    ports  = "; ".join(f"{p}/{s}" if s else str(p) for p, s in r["open"])
                    status = r["error"] or ("open" if r["open"] else "no open ports")
                    writer.writerow([r["host"], r["ip"] or "", ports, len(r["open"]), status])
            self.out = str(out)
        except Exception:
            self.out = None

    def start(self, targets, csv_path=None, source=""):
        Thread(target=self.run,
               kwargs={"targets": targets, "csv_path": csv_path, "source": source},
               daemon=True).start()

    def stop(self):
        self.stop_flag = True
        self.scanning  = False

    @property
    def status(self):
        return {
            "Scanning" : self.scanning,
            "Scanned"  : self.scanned,
            "Online"   : self.online,
            "Errors"   : self.errors,
            "Found"    : self.found,
            "Hosts"    : self.done_hosts,
        }


prober = PortProber()
