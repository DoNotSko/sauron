import math
import select
import random
import time

import sys
if sys.platform == 'win32':
    import msvcrt
    def get_char():
        return msvcrt.getch()

WORDMARK = r"""
   ▄▄▄▄▄   ▄▄▄▄   ▄   ▄  ▄▄▄▄   ▄▄▄▄   ▄   ▄
   █      █    █  █   █  █   █  █   █  ██  █
   ▀▀▀▀█  █▀▀▀▀█  █   █  █▀▀▀▄  █   █  █ █ █
   ▄▄▄▄▀  █    █  ▀▄▄▄▀  █   █  ▀▄▄▄▀  █  ██
"""

RAMP = " .:;+=*oxcz7IX#%8@"


def _ss(x, a, b):
    if x <= a:
        return 0.0
    if x >= b:
        return 1.0
    t = (x - a) / (b - a)
    return t * t * (3.0 - 2.0 * t)


def _fire(h):
    h = max(0.0, min(1.5, h))
    r = _ss(h, 0.02, 0.45) * 255.0
    g = _ss(h, 0.38, 1.05) * 255.0
    b = _ss(h, 0.90, 1.45) * 255.0
    b += (0.28 - min(h, 0.28)) * 55.0
    return (min(255, int(r)), min(255, int(g)), min(255, int(b)))


def _inject(heat, W, H, cx, cy, rx, ry, lx, ly, dilate, aura, blink, t,
            shock_r=0.0, shock_amp=0.0):
    has_shock = shock_amp > 0.01
    for y in range(H):
        row = heat[y]
        dyb = (y - cy) / ry
        for x in range(W):
            dx  = (x - cx) / rx
            dy  = dyb
            rr0 = math.hypot(dx, dy)
            lid = (1.0 - dx * dx) * blink
            if abs(dx) < 1.0 and abs(dy) <= lid and lid > 0.02:
                px = dx - lx * 0.62
                py = (dy - ly * 0.78) / max(0.1, blink)
                pw = 0.035 + dilate * 0.10
                ph = 0.55 + dilate * 0.30
                if abs(px) < pw and abs(py) < ph * (1.0 - dx * dx) * 1.25:
                    row[x] = 0.0
                else:
                    rr  = math.hypot(dx, dy / max(0.1, blink))
                    ang = math.atan2(dy, dx)
                    fib = 0.80 + 0.20 * math.sin(ang * 20.0 + 4.0 * rr - t * 1.2)
                    val = (0.52 + 0.62 * (1.0 - rr)) * fib
                    dp  = math.hypot(px / (pw * 3.0 + 1e-3), py / (ph * 1.3 + 1e-3))
                    if dp < 1.5:
                        val += (1.5 - dp) * 0.55
                    v = min(1.5, val * aura)
                    if v > row[x]:
                        row[x] = v
            else:
                floor = max(0.0, 0.85 - max(0.0, rr0 - 1.0) * 1.15) * aura * 0.55
                if floor > row[x]:
                    row[x] = floor
            if has_shock:
                dr = abs(rr0 - shock_r)
                if dr < 0.42:
                    row[x] = min(1.5, row[x] + shock_amp * (1.0 - dr / 0.42))


def _advect(heat, W, H):
    nh = [[0.0] * W for _ in range(H)]
    for y in range(1, H):
        hy = heat[y]
        for x in range(W):
            src = hy[x]
            if src <= 0.02:
                continue
            tx = x + random.randint(-1, 1)
            if 0 <= tx < W:
                v = src - random.random() * 0.16
                if v > nh[y - 1][tx]:
                    nh[y - 1][tx] = v
    return nh


def _draw(heat, W, H):
    out = []
    n = len(RAMP) - 1
    for y in range(H):
        hy = heat[y]
        s, prev = [], None
        for x in range(W):
            h = hy[x]
            if h <= 0.04:
                s.append(" ")
            else:
                col = _fire(h)
                if col != prev:
                    s.append(f"\033[38;2;{col[0]};{col[1]};{col[2]}m"); prev = col
                s.append(RAMP[min(n, int(h / 1.5 * n))])
        s.append("\033[K")
        out.append("".join(s))
    return out


def _check_skip() -> bool:
    if sys.platform == "win32":
        return msvcrt.kbhit() and msvcrt.getch() in (b"\r", b"\n")
    return bool(select.select([sys.stdin], [], [], 0)[0]) and sys.stdin.read(1) in ("\r", "\n")


def boot_animation():
    import shutil
    cols, rows = shutil.get_terminal_size((100, 32))
    W  = max(60, min(cols, 200))
    H  = max(22, min(rows, 60))
    ox = max(0, (cols - W) // 2)
    oy = max(0, (rows - H) // 2)
    cx, cy = (W - 1) / 2.0, (H - 1) / 2.0
    ry = H * 0.25
    rx = ry * 3.4

    heat = [[0.0] * W for _ in range(H)]
    lx = ly = dilate = aura = 0.0
    blink = 1.0
    t = 0.0

    sched = [
        (0.0,   0.00, 0.0, 1.0, 1.0, 12),
        (-0.90, 0.05, 0.0, 1.0, 1.0,  7),
        (0.90, -0.05, 0.0, 1.0, 1.0,  7),
        (0.00,  0.00, 0.0, 1.0, 0.05, 3),
        (0.00,  0.00, 0.0, 1.0, 1.0,  3),
        (0.05, -0.85, 0.0, 1.0, 1.0,  6),
        (0.00,  0.85, 0.0, 1.0, 1.0,  6),
        (-0.55, 0.35, 0.0, 1.0, 1.0,  6),
        (0.00,  0.00, 0.0, 1.0, 1.0,  5),
        (0.00,  0.00, 0.8, 1.5, 1.0, 30),
    ]

    def _shock(sf):
        best_r, best_amp = 0.0, 0.0
        for launch in (0, 15):
            age = sf - launch
            if 0 <= age < 17:
                amp = 1.4 * (1.0 - age / 17.0)
                if amp > best_amp:
                    best_amp, best_r = amp, 0.2 + age * 0.22
        return best_r, best_amp

    sys.stdout.write("\033[48;2;0;0;0m\033[2J\033[?25l")
    sys.stdout.flush()
    try:
        for idx, (tx, ty, td, ta, tb, hold) in enumerate(sched):
            stare = idx == len(sched) - 1
            for sf in range(hold):
                lx     += (tx - lx) * 0.34
                ly     += (ty - ly) * 0.34
                dilate += (td - dilate) * 0.26
                aura   += (ta - aura) * 0.20
                blink  += (tb - blink) * 0.55
                sr, sa = _shock(sf) if stare else (0.0, 0.0)
                _inject(heat, W, H, cx, cy, rx, ry, lx, ly, dilate, aura, blink, t, sr, sa)
                buf = ["\033[48;2;0;0;0m"]
                for i, ln in enumerate(_draw(heat, W, H)):
                    buf.append(f"\033[{oy + i + 1};{ox + 1}H" + ln)
                sys.stdout.write("".join(buf))
                sys.stdout.flush()
                if _check_skip():
                    return
                heat = _advect(heat, W, H)
                time.sleep(0.05)
                t += 0.35
    finally:
        sys.stdout.write("\033[0m\033[?25h")
        sys.stdout.flush()

    cols, rows = shutil.get_terminal_size((100, 32))
    wlines = [ln.rstrip() for ln in WORDMARK.strip("\n").split("\n")]
    ded    = min((len(ln) - len(ln.lstrip()) for ln in wlines if ln.strip()), default=0)
    wlines = [ln[ded:] for ln in wlines]
    wmaxw  = max((len(ln) for ln in wlines), default=0)
    creds  = ["developed by kizzycpt", "(concept by ringmst4r)"]
    top    = max(0, (rows - len(wlines) - len(creds) - 1) // 2)
    wx0    = max(0, (cols - wmaxw) // 2)

    sys.stdout.write("\033[48;2;0;0;0m\033[2J")
    for i, line in enumerate(wlines):
        sys.stdout.write(f"\033[{top + i + 1};{wx0 + 1}H\033[38;2;255;70;24m" + line)
    cy0 = top + len(wlines) + 1
    for j, cred in enumerate(creds):
        x = max(0, (cols - len(cred)) // 2)
        sys.stdout.write(f"\033[{cy0 + j + 1};{x + 1}H\033[90m" + cred)
    sys.stdout.write("\033[0m")
    sys.stdout.flush()
    time.sleep(1.6)
