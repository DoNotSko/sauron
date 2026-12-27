#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sauron - Net Attack/Monitor Dashboard
    recreated by kizzycpt (ringmst4r)

- Neofetch-style system information
- IDS monitoring and counter-intelligence tools
- Network scanner  (S → open panel, S again → start scan)
"""

import os
import sys
import time
import math
import threading
import platform
import json
import urllib.request
import urllib.error
import csv
import subprocess
import select
import argparse
import ctypes
import psutil

from blessed import Terminal
from datetime import datetime, timedelta
from collections import deque
from pathlib import Path


# ── Core panel objects ────────────────────────────────────────────────────────
from modes.netscan          import net_scan_panel
from modes.IDS              import ids_panel
from variables.poisons.ARP  import arp_p, arp_poison, vlan_poison

# ── Dashboard / renderer classes ──────────────────────────────────────────────
from frontend.globe                         import Globe
from variables.nodeinfo.firewall            import FirewallLogParser
from frontend.dashboard                     import Dashboard
from frontend.animations                    import boot_animation
from frontend.icons                         import *
from frontend.constants                     import VERSION, RESET, rgb, rgb_bg

# ── Optional feature modules ─────────────────────────────────────────────────
try:
    from modes.netscan import scan_mode
    HAS_NETSCAN = True
except ImportError:
    HAS_NETSCAN = False

try:
    from modes.IDS import ids_loop
    HAS_IDS = True
except ImportError:
    HAS_IDS = False



try:
    from variables.poisons.ARP import arp_poison
    HAS_ARP_POISON = True
except ImportError:
    HAS_ARP_POISON = False



# ── Windows VT100 / UTF-8 setup ───────────────────────────────────────────────
if sys.platform == "win32":
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass



# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Sauron - Network Attack Monitor Dashboard")
    parser.add_argument("--theme",    choices=list(Dashboard.THEMES), default="matrix")
    parser.add_argument("--rotation", type=int, default=50,
                        help="Globe rotation period in seconds (default: 50)")
    parser.add_argument("--log-path", type=str, default=None,
                        help="Custom firewall log path (auto-detected if omitted)")
    args = parser.parse_args()

    boot_animation()

    dashboard = Dashboard(
        rotation_period = args.rotation,
        theme           = args.theme,
        log_path        = args.log_path,
    )

    if not dashboard.use_real_logs:
        _warn_no_logs(dashboard)

    try:
        dashboard.run()
    finally:
        print("\033[?25h", end="", flush=True)


def _win_fix_script(user):
    return (
        "netsh advfirewall set allprofiles logging droppedconnections enable | Out-Null; "
        "$dir = Join-Path $env:SystemRoot 'System32\\LogFiles\\Firewall'; "
        "if (!(Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "
        f"icacls $dir /grant '{user}:(OI)(CI)R' | Out-Null; "
        "$log = Join-Path $dir 'pfirewall.log'; "
        f"if (Test-Path $log) {{ icacls $log /grant '{user}:(R)' | Out-Null }}"
    )


def _run_elevated_windows(script):
    import base64
    enc   = base64.b64encode(script.encode("utf-16-le")).decode()
    outer = ("$p = Start-Process powershell -Verb RunAs -Wait -PassThru "
             f"-ArgumentList '-NoProfile','-EncodedCommand','{enc}'; exit $p.ExitCode")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", outer], timeout=180)
        return r.returncode == 0
    except Exception:
        return False


def _linux_fix_cmds(logpath, user):
    import shlex
    cmds = ["ufw logging on"]
    if logpath == "journalctl":
        if user:
            cmds.append(f"usermod -aG systemd-journal {shlex.quote(user)}")
    elif logpath:
        cmds.append(f"chmod o+r {shlex.quote(logpath)}")
    return " && ".join(cmds)


def _run_elevated_unix(cmd):
    import shutil
    if os.environ.get("DISPLAY") and shutil.which("pkexec"):
        launcher = ["pkexec", "sh", "-c", cmd]
    elif shutil.which("sudo"):
        launcher = ["sudo", "sh", "-c", cmd]
    else:
        return False
    try:
        return subprocess.run(launcher, timeout=180).returncode == 0
    except Exception:
        return False


def _apply_fix(dashboard):
    user    = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    logpath = str(dashboard.log_parser.log_path)
    if sys.platform == "win32":
        return _run_elevated_windows(_win_fix_script(user))
    if sys.platform.startswith("linux"):
        return _run_elevated_unix(_linux_fix_cmds(logpath, user))
    return False


def _warn_no_logs(dashboard: Dashboard):
    """Diagnostic output when no active firewall log source is found."""
    import time
    from pathlib import Path

    print("\033[2J\033[H\033[31m")
    lp      = dashboard.log_parser.log_path
    lp_path = Path(str(lp))

    if lp == "journalctl":
        print("✗ journalctl is unavailable or returned no kernel messages.")
    elif dashboard.log_error == "permission":
        print(f"✗ Firewall log not readable (permission denied): {lp}")
    elif lp_path.exists():
        import time as _t
        st  = lp_path.stat()
        age = int((_t.time() - st.st_mtime) / 60)
        print(f"✗ Firewall log INACTIVE: {lp}")
        print(f"  Last updated {age} min ago  |  Size: {st.st_size} bytes")
    else:
        print(f"✗ Firewall log not found: {lp}")

    print("\033[33m")
    if sys.platform == "win32":
        if dashboard.log_error == "permission":
            print("  pfirewall.log exists but your user cannot read it.")
            print("  Fix in an elevated (Administrator) PowerShell, then relaunch:")
            print(r'    $log = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"')
            print(r'    icacls $log /grant "$($env:USERNAME):(R)"')
            print("  Or launch Sauron from an Administrator terminal.")
        else:
            print("  Enable logging in an elevated (Administrator) PowerShell, then relaunch:")
            print("    netsh advfirewall set allprofiles logging droppedconnections enable")
            print("  Or: Win+R → wf.msc → Properties → Logging → Log dropped packets = YES")
    else:
        print("  Enable UFW logging: sudo ufw logging on")
    print("\n\033[36m  Dashboard will run with no live data until logging is enabled.\033[0m\n")

    can_fix = sys.platform == "win32" or sys.platform.startswith("linux")
    prompt  = "\033[33m[1] Continue anyway  [2] Exit"
    if can_fix:
        prompt += "  [3] Fix it for me (asks for admin)"
    prompt += ": \033[0m"

    try:
        choice = input(prompt).strip()
    except (KeyboardInterrupt, EOFError):
        sys.exit(0)

    if choice == "2":
        sys.exit(0)

    if choice == "3" and can_fix:
        print("\033[36m  Requesting elevated access...\033[0m")
        if _apply_fix(dashboard):
            dashboard.log_error     = None
            dashboard.use_real_logs = dashboard._verify_firewall_logging_active()
            if dashboard.use_real_logs:
                print("\033[32m  ✓ Fixed — live firewall feed enabled.\033[0m")
            else:
                print("\033[32m  ✓ Logging enabled and read access granted.\033[0m")
                print("\033[36m  Relaunch Sauron for live data once packets are dropped.\033[0m")
        else:
            print("\033[31m  ✗ Fix not applied (cancelled or unavailable). Use the manual steps above.\033[0m")
        time.sleep(2.0)


# good luck ;)
if __name__ == "__main__":
    main()