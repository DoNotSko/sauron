# ── Version ───────────────────────────────────────────────────────────────────
VERSION = "1.7.2"
CREDIT  = "Developed by Samuel Q"



# ── Colour helpers ────────────────────────────────────────────────────────────
def rgb(r, g, b):
    """ANSI foreground RGB escape."""
    return f"\033[38;2;{r};{g};{b}m"

def rgb_bg(r, g, b):
    """ANSI background RGB escape."""
    return f"\033[48;2;{r};{g};{b}m"

RESET = "\033[0m"


# ── Palette ───────────────────────────────────────────────────────────────────
# A Vault443-style, accent-derived palette so the whole UI reads as one system.

BLACK = (0, 0, 0)
WHITE = (255, 255, 255)


def lerp(a, b, t):
    """Blend two RGB tuples, t in [0, 1]."""
    return tuple(int(x + (y - x) * t) for x, y in zip(a, b))


def build_palette(accent):
    """Derive the full UI palette from a single accent colour."""
    return {
        "accent": accent,
        "paper":  lerp(accent, WHITE, .62),
        "dim":    lerp(lerp(accent, WHITE, .35), BLACK, .28),
        "faint":  lerp(accent, BLACK, .66),
        "ghost":  lerp(accent, BLACK, .86),
        "bg":     lerp(BLACK, accent, .035),
        "ink":    lerp(BLACK, accent, .06),
        "ok":     (80,  200, 120),
        "warn":   (230, 200, 80),
        "bad":    (240, 100, 100),
    }