import sys
import socket, random, ipaddress, json

from threading              import Thread, Lock
from concurrent.futures     import ThreadPoolExecutor
from pathlib                import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from variables.utils.dataset import JsonlWriter

base_dir    = Path(__file__).resolve().parent
project_dir = base_dir.parent
data_dir    = project_dir / "variables" / "utils" / "country"

_PORT_SERVICE = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 119: "NNTP",
    123: "NTP", 135: "MSRPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IKE", 514: "Syslog", 515: "LPD", 548: "AFP", 554: "RTSP",
    587: "SMTP-SUB", 631: "IPP", 636: "LDAPS", 873: "rsync", 902: "VMware",
    989: "FTPS-DATA", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-ALT",
}


class MassIPScanner:

    @staticmethod
    def _load_country_blocks(data_dir):
        country_blocks = []
        for json_path in data_dir.glob("*/*.json"):
            country = json_path.parent.name
            try:
                with json_path.open(encoding="utf-8") as f:
                    data = json.load(f)
                prefixes = data["prefixes"]
            except Exception:
                continue
            if isinstance(prefixes, dict):
                cidrs = [cidr for prefix_list in prefixes.values() for cidr in prefix_list]
            else:
                cidrs = prefixes
            for cidr in cidrs:
                try:
                    country_blocks.append((country, ipaddress.ip_network(cidr, strict=False)))
                except ValueError:
                    continue
        return country_blocks

    def __init__(self):
        self.scanning       = False
        self.scan_done      = False

        self.online_ips     = 0
        self.scanned_ips    = 0
        self.found          = []
        self.errors         = 0

        self.ports          = [7, 19, 20, 21, 22, 23, 25, 42, 43, 49, 53, 67, 68, 69, 70, 79, 80, 88,
                                102, 110, 113, 119, 123, 135, 137, 138, 139, 143, 161, 162, 177, 179,
                                194, 201, 264, 318, 381, 383, 389, 411, 412, 427, 443, 445, 464, 465,
                                497, 500, 512, 513, 514, 515, 520, 521, 540, 548, 554, 546, 547, 560,
                                563, 587, 591, 593, 596, 631, 636, 639, 646, 691, 860, 873, 902, 989,
                                990, 993, 995,]

        self.threads        = 250
        self.timeout        = 1
        self.save           = False
        self.save_results   = JsonlWriter("ip_scan")

        self.blocks         = []
        self.country_blocks = None
        self._pool_iter     = None
        self.lock           = Lock()

        self.country        = False

    def _country_data(self):
        if self.country_blocks is None:
            self.country_blocks = self._load_country_blocks(data_dir)
        return self.country_blocks

    def _track_ip_blocks(self):
        with self.lock:
            while True:
                if self._pool_iter is not None:
                    nxt = next(self._pool_iter, None)
                    if nxt is not None:
                        self.scanned_ips += 1
                        return str(nxt)
                    self._pool_iter = None

                if not self.blocks:
                    return None

                block = self.blocks.pop(0)
                try:
                    self._pool_iter = ipaddress.ip_network(block, strict=False).hosts()
                except ValueError:
                    self._pool_iter = None

    def _make_random_ip(self):
        ip = (f'{random.randint(1, 254)}.{random.randint(0, 255)}.'
              f'{random.randint(0, 255)}.{random.randint(1, 254)}')

        with self.lock:
            self.scanned_ips += 1

        return ip

    def _get_ip(self):
        if self.country:
            return self._track_ip_blocks()

        return self._make_random_ip()

    def _country_for_ip(self, ip):
        address = ipaddress.ip_address(ip)
        matches = [
            (network.prefixlen, country)
            for country, network in self._country_data()
            if address.version == network.version and address in network
        ]
        return max(matches)[1] if matches else None

    def blocks_for_country(self, country):
        if not country:
            return []
        return [
            str(network)
            for block_country, network in self._country_data()
            if block_country.casefold() == country.casefold()
        ]

    def _validate_ip(self, ip):
        for port in self.ports:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(self.timeout)
                    result = s.connect_ex((ip, int(port)))

                if result == 0:
                    with self.lock:
                        self.online_ips += 1
                        self.found.append((ip, port))

                    if self.save:
                        self.save_results.write({
                            "ip":      ip,
                            "port":    int(port),
                            "service": _PORT_SERVICE.get(int(port)),
                            "proto":   "tcp",
                        })

                    return f"[+] {ip} --> {port}"

            except OSError:
                with self.lock:
                    self.errors += 1

    def _ip_threadder(self):
        while self.scanning:
            ip = self._get_ip()

            if ip is None:
                self.scanning  = False
                break
            self._validate_ip(ip)

    def run(self, ports=None, threads=None, blocks=None):
        self.scanning       = True
        self.scan_done      = False

        self.online_ips     = 0
        self.scanned_ips    = 0

        self.found          = []
        self.errors         = 0

        self._pool_iter     = None

        if ports:
            self.ports      = ports

        if threads:
            self.threads    = threads

        if blocks is not None:
            self.blocks     = list(blocks)

        if self.save:
            self.save_results.start_run("scan")

        try:
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = [executor.submit(self._ip_threadder) for _ in range(self.threads)]
                for f in futures:
                    f.result()

        except KeyboardInterrupt:
            self.scanning   = False

        except Exception as e:
            self.scanning   = False
            return f"Fatal Error: {e}"

        finally:
            self.scanning   = False
            self.scan_done  = True

            if self.save and self.found:
                print(f"[+] Saved {len(self.found)} results → {self.save_results.path}")

    def start(self, ports=None, threads=None, blocks=None):
        Thread(target=self.run, kwargs={"ports": ports, "threads": threads, "blocks": blocks}, daemon=True).start()

    @property
    def status(self):
        return {
            "Scanning"       : self.scanning,
            "Scanned"        : self.scanned_ips,
            "Online"         : self.online_ips,
            "Errors"         : self.errors,
            "Found"          : self.found,
            "Scanned Blocks" : self.blocks,
        }


mass_ip_scanner = MassIPScanner()
