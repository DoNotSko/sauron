"""Cross-platform network-interface listing with human-readable names.

`netifaces.interfaces()` returns raw adapter GUIDs on Windows (an unreadable
"{3F1B…}" string), so the pickers use this instead: psutil gives friendly names
("Ethernet", "Wi-Fi", "lo", "eth0") plus the IPv4 address on every platform.
"""

import socket

try:
    import psutil
except Exception:
    psutil = None

try:
    import netifaces
except Exception:
    netifaces = None


def _base(ip):
    return ip.rsplit(".", 1)[0] + "." if ip and "." in ip else ""


def list_ifaces(include_loopback=True):
    """Return [{'name', 'ip', 'base', 'up'}], best (up + IPv4) first, loopback last."""
    out, seen = [], set()

    if psutil:
        try:
            stats = psutil.net_if_stats()
            for name, snics in psutil.net_if_addrs().items():
                if name in seen:
                    continue
                ip = next((s.address for s in snics
                           if s.family == socket.AF_INET and s.address), "")
                is_lo = ip.startswith("127.") or name.lower() in ("lo", "loopback")
                if is_lo and not include_loopback:
                    continue
                up = True
                try:
                    up = stats[name].isup
                except Exception:
                    pass
                seen.add(name)
                out.append({"name": name, "ip": ip, "base": _base(ip), "up": up})
        except Exception:
            pass

    if not out and netifaces:
        try:
            for name in netifaces.interfaces():
                try:
                    addrs = netifaces.ifaddresses(name).get(netifaces.AF_INET, [])
                except Exception:
                    addrs = []
                ip = addrs[0].get("addr", "") if addrs else ""
                if (ip.startswith("127.") or name.lower() in ("lo", "loopback")) and not include_loopback:
                    continue
                out.append({"name": name, "ip": ip, "base": _base(ip), "up": True})
        except Exception:
            pass

    out.sort(key=lambda d: (not (d["up"] and d["ip"]), d["ip"].startswith("127.")))
    return out
