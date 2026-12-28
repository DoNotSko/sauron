"""Cell-based truecolor canvas + widgets (Pane, Menu, Field, Scroll).

Ported from the sibling Vault443 project so Sauron's menu and panels share
its modern, sleek look: rounded frames, an accent-derived palette, glowing
menus and flicker-free diff rendering.
"""

import math, os, sys, unicodedata

from functools import lru_cache

from frontend.constants import RESET, lerp

BLANK = (" ", None, None)


def char_width(ch):
    if ch.isascii():
        return 1
    if unicodedata.combining(ch) or ch in "\u200b\u200d\ufe0e\ufe0f":
        return 0
    return 2 if unicodedata.east_asian_width(ch) in "WF" else 1


def width(text):
    return len(text) if text.isascii() else sum(map(char_width, text))


def clip(text, room):
    if text.isascii():
        return text[:max(0, room)]
    for i, ch in enumerate(text):
        room -= char_width(ch)
        if room < 0:
            return text[:i]
    return text


def fit(text, room):
    text = str(text)
    if width(text) <= room:
        return text
    return clip(text, room - 1) + "…" if room > 0 else ""


def pad(text, room):
    text = fit(text, room - 1)
    return text + " " * (room - width(text))


def wrap(text, room):
    lines, line = [], ""
    for word in str(text).split():
        joined = f"{line} {word}" if line else word
        if width(joined) <= room:
            line = joined
            continue
        if line:
            lines.append(line)
        while width(word) > room:
            part = clip(word, room) or word[0]
            lines.append(part)
            word = word[len(part):]
        line = word
    return lines + [line] if line else lines


def has_truecolor(term):
    return (sys.platform == "win32" or term.number_of_colors > 256
            or os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"))


def _to_256(c):
    r, g, b = c
    if max(c) - min(c) < 10:
        return 16 if r < 4 else 231 if r > 246 else 232 + min(23, (r - 4) // 10)
    return 16 + 36 * round(r / 51) + 6 * round(g / 51) + round(b / 51)


@lru_cache(maxsize=8192)
def _sgr(fg, bg, truecolor):
    if truecolor:
        return f"\033[38;2;{fg[0]};{fg[1]};{fg[2]};48;2;{bg[0]};{bg[1]};{bg[2]}m"
    return f"\033[38;5;{_to_256(fg)};48;5;{_to_256(bg)}m"


class Canvas:

    def __init__(self, w, h, bg):
        self.w, self.h, self.bg = w, h, bg
        self.rows = [[BLANK] * w for _ in range(h)]

    def text(self, x, y, text, fg, bg=None, right=None):
        limit = self.w if right is None else min(self.w, right)
        text  = str(text)
        if not 0 <= y < self.h:
            return x + len(text)
        row = self.rows[y]
        for ch in text:
            size = char_width(ch)
            if not size:
                continue
            if not ch.isprintable():
                ch = " "
            if x + size > limit:
                break
            if x >= 0:
                row[x] = (ch, fg, bg)
                if size == 2 and x + 1 < self.w:
                    row[x + 1] = ("", fg, bg)
            x += size
        return x

    def fill(self, x, y, w, h, bg=None):
        cell = (" ", None, bg)
        for yy in range(max(0, y), min(self.h, y + h)):
            for xx in range(max(0, x), min(self.w, x + w)):
                self.rows[yy][xx] = cell

    def paste(self, x, y, cells):
        for dy, line in enumerate(cells):
            for dx, cell in enumerate(line):
                if 0 <= y + dy < self.h and 0 <= x + dx < self.w:
                    self.rows[y + dy][x + dx] = cell

    def box(self, x, y, w, h, pal, title="", note=""):
        line = pal["faint"]
        self.text(x, y, "╭" + "─" * (w - 2) + "╮", line)
        for yy in range(y + 1, y + h - 1):
            self.text(x, yy, "│", line)
            self.text(x + w - 1, yy, "│", line)
        self.text(x, y + h - 1, "╰" + "─" * (w - 2) + "╯", line)
        if title:
            self.text(x + 2, y, f" {title} ", pal["paper"], right=x + w - 2)
        if note and len(note) + len(title) + 8 < w:
            self.text(x + w - len(note) - 4, y, f" {note} ", pal["dim"])

    def diff(self, prev, truecolor=True):
        if prev and (prev.w, prev.h, prev.bg) != (self.w, self.h, self.bg):
            prev = None
        out  = [] if prev else [_sgr(self.bg, self.bg, truecolor), "\033[2J"]
        last = None
        for y, row in enumerate(self.rows):
            old = prev.rows[y] if prev else None
            if row == old:
                continue
            x = 0
            end = self.w - (y == self.h - 1)
            while x < end:
                if old and old[x] == row[x]:
                    x += 1
                    continue
                if row[x][0] == "" and x:
                    x -= 1
                out.append(f"\033[{y + 1};{x + 1}H")
                while x < end and (not old or old[x] != row[x] or row[x][0] == ""):
                    ch, fg, bg = row[x]
                    code = _sgr(fg or self.bg, bg or self.bg, truecolor)
                    if code != last:
                        out.append(code)
                        last = code
                    out.append(ch)
                    x += 1
        if last:
            out.append(RESET)
        return "".join(out)


class Menu:

    FADE = .13

    def __init__(self, items, index=0):
        self.items = list(items)
        self.index = index
        self.glow  = [float(i == index) for i in range(len(self.items))]

    @property
    def value(self):
        return self.items[self.index][3]

    def move(self, step):
        self.index = (self.index + step) % len(self.items)

    def tick(self, dt):
        step = dt / self.FADE
        for i, g in enumerate(self.glow):
            goal = float(i == self.index)
            self.glow[i] = min(goal, g + step) if goal > g else max(goal, g - step)

    def on_key(self, key):
        if key in ("up", "k"):
            self.move(-1)
        elif key in ("down", "j", "tab"):
            self.move(1)
        elif key == "home":
            self.index = 0
        elif key == "end":
            self.index = len(self.items) - 1
        elif key == "enter":
            return "submit"
        elif key == "esc":
            return "cancel"
        else:
            for i, item in enumerate(self.items):
                if item[2] and key == item[2].lower():
                    self.index = i
                    return "submit"
        return None

    def height(self, pitch):
        return len(self.items) * pitch + (pitch == 3)

    def draw(self, c, x, y, w, pal, pitch=3, badges=None):
        fills = [lerp(pal["bg"], pal["accent"], g) if g > .02 else None for g in self.glow]

        if pitch == 3:
            for i in range(len(self.items) + 1):
                above = fills[i - 1] if i else None
                below = fills[i] if i < len(self.items) else None
                if above or below:
                    c.text(x, y + i * 3, "▀" * w, above, below)

        for i, (label, desc, key, _) in enumerate(self.items):
            top, fill = y + i * pitch + (pitch == 3), fills[i]
            lit       = self.glow[i] > .5
            name_c    = pal["ink"] if lit else pal["paper"]
            desc_c    = pal["ink"] if lit else pal["dim"]
            key_c     = pal["ink"] if lit else pal["accent"]
            c.fill(x, top, w, min(pitch, 2), fill)

            right = x + w - 3
            if key:
                c.text(right, top, key.upper(), key_c, fill)
            badge = (badges or {}).get(i)
            if badge:
                right -= len(badge) + 3
                c.text(right, top, badge, name_c if lit else pal["accent"], fill)
            if pitch == 1:
                c.text(x + 2, top, label, name_c, fill, right)
                c.text(x + 18, top, fit(desc, right - x - 20), desc_c, fill, right)
            else:
                c.text(x + 2, top, label, name_c, fill, right)
                c.text(x + 2, top + 1, fit(desc, w - 4), desc_c, fill, x + w)


class Field:

    def __init__(self, label, text="", keys="Enter Continue   ·   Esc Cancel", recent=()):
        self.label  = label
        self.text   = text
        self.pos    = len(text)
        self.keys   = "↑↓ Recent   ·   " + keys if recent else keys
        self.error  = ""
        self.recent = [*recent, ""]
        self._at    = -1

    @property
    def value(self):
        return self.text.strip()

    def set(self, text):
        self.text, self.pos, self.error = text, len(text), ""

    def on_key(self, key):
        if key == "enter":
            return "submit"
        if key == "esc":
            return "cancel"
        if key in ("left", "right"):
            if not self.text:
                return "pass"
            self.pos = max(0, min(len(self.text), self.pos + (1 if key == "right" else -1)))
        elif key in ("up", "down") and len(self.recent) > 1:
            self._at = (self._at + (1 if key == "up" else -1)) % len(self.recent)
            self.set(self.recent[self._at])
        elif key == "home":
            self.pos = 0
        elif key == "end":
            self.pos = len(self.text)
        elif key == "backspace" and self.pos:
            self.text  = self.text[:self.pos - 1] + self.text[self.pos:]
            self.pos  -= 1
            self.error = ""
        elif key == "delete":
            self.text  = self.text[:self.pos] + self.text[self.pos + 1:]
            self.error = ""
        elif len(key) == 1 and key.isprintable():
            self.text  = self.text[:self.pos] + key + self.text[self.pos:]
            self.pos  += 1
            self.error = ""
        return None


class Pane:

    LABEL = 11

    def __init__(self, canvas, x, y, w, h, pal, now):
        self.c, self.x, self.y, self.w, self.h = canvas, x, y, w, h
        self.pal, self.now = pal, now
        self.row = 0

    @property
    def left(self):
        return self.h - self.row

    def line(self, *segments):
        if self.row < self.h:
            x, right = self.x, self.x + self.w
            for text, role in segments:
                x = self.c.text(x, self.y + self.row, text, self.pal[role], right=right)
        self.row += 1

    def gap(self):
        self.row += 1

    def rule(self):
        self.line(("─" * self.w, "faint"))

    def field(self, label, *segments):
        segments = [s if isinstance(s, tuple) else (s, "paper") for s in segments]
        used     = self.LABEL
        clipped  = []
        for text, role in segments:
            text  = fit(text, max(0, self.w - used))
            used += width(text)
            clipped.append((text, role))
        self.line((f"{label:<{self.LABEL}}", "dim"), *clipped)

    def say(self, text, role="paper", dot=None):
        for i, line in enumerate(wrap(text, self.w - (2 if dot else 0))):
            self.line(*([("● " if i == 0 else "  ", dot)] if dot else []), (line, role))

    def state(self, text, role, busy=False):
        x = self.c.text(self.x, self.y + self.row, f"{'Status':<{self.LABEL}}", self.pal["dim"])
        colour = self.pal[role]
        if busy:
            pulse  = abs((self.now * 1.1) % 2 - 1)
            colour = lerp(self.pal["ghost"], colour, .25 + .75 * pulse)
        x = self.c.text(x, self.y + self.row, "● ", colour)
        self.c.text(x, self.y + self.row, fit(text, self.x + self.w - x), self.pal["paper"])
        self.row += 1

    def bar(self, fraction):
        w    = self.w - 8
        half = int(max(0, min(1, fraction)) * w * 2)
        full = half // 2
        self.line(("━" * full + "╸" * (half % 2), "accent"), ("━" * (w - full - half % 2), "ghost"),
                  (f"{fraction * 100:7.1f}%", "paper"))

    def ask(self, field):
        self.line((field.label, "dim"))
        y     = self.y + self.row
        room  = self.w - 4
        start = max(0, field.pos - room + 1)
        while width(field.text[start:field.pos]) >= room:
            start += 1
        self.c.text(self.x, y, "› ", self.pal["accent"])
        self.c.text(self.x + 2, y, clip(field.text[start:], room), self.pal["paper"])
        if self.now % 1 < .55:
            under = field.text[field.pos:field.pos + 1] or " "
            self.c.text(self.x + 2 + width(field.text[start:field.pos]), y, under, self.pal["ink"], self.pal["accent"])
        self.row += 1
        self.rule()
        if field.error:
            self.say(field.error, dot="bad")

    def table(self, columns, rows, scroll, reserve=0):
        self.line(*((pad(t, w), "dim") for t, w in columns))
        visible = max(1, self.left - reserve)
        top     = scroll.window(len(rows), visible)
        first   = self.row
        for row in rows[top:top + visible]:
            self.line(*((pad(text, w), role) for (text, role), (_, w) in zip(row, columns)))
        if len(rows) > visible:
            size  = max(1, visible * visible // len(rows))
            start = (visible - size) * top // max(1, len(rows) - visible)
            for i in range(visible):
                on = start <= i < start + size
                self.c.text(self.x + self.w - 1, self.y + first + i, "▐",
                            self.pal["accent" if on else "ghost"])
        self.row = first + visible


class Scroll:

    def __init__(self, follow=False):
        self.top    = 0
        self.follow = follow
        self._auto  = follow
        self._page  = 10

    def on_key(self, key):
        step = {"up": -1, "down": 1, "pgup": -self._page, "pgdn": self._page,
                "home": -1 << 30, "end": 1 << 30}.get(key)
        if step is None:
            return False
        self.top   = max(0, self.top + step)
        self._auto = False
        return True

    def window(self, total, visible):
        last       = max(0, total - visible)
        self._page = max(1, visible - 1)
        if self._auto or self.top >= last:
            self.top   = last
            self._auto = self.follow
        return self.top
